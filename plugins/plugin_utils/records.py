# SPDX-License-Identifier: GPL-3.0-or-later
"""The record shapes converg persists and reasons about.

Every record is a frozen dataclass so a value cannot be edited in place after a
decision has been based on it. Records convert to and from plain dictionaries
because the spool stores canonical JSON, not pickled objects.
"""
from __future__ import annotations

import hashlib
from collections.abc import Mapping
from copy import deepcopy
from dataclasses import asdict, dataclass, field
from dataclasses import fields as dataclass_fields
from types import MappingProxyType
from typing import Any

from ansible_collections.converg.verify.plugins.plugin_utils.contract import (
    Cell,
    ParseResult,
    Row,
    SetRow,
    SubjectKey,
    row_from_dict,
)

SCHEMA_VERSION = "converg.v1"
DEADLINE_EXPIRED = "observation deadline expired"
HORIZON_EXPIRED = "observation horizon expired before converg finished reading the device"


def _freeze(value: Any) -> Any:
    if isinstance(value, Mapping):
        return MappingProxyType({key: _freeze(child) for key, child in value.items()})
    if isinstance(value, (list, tuple)):
        return tuple(_freeze(child) for child in value)
    return value


def _freeze_mapping(value: Mapping[str, Any]) -> Mapping[str, Any]:
    frozen = _freeze(deepcopy(dict(value)))
    if isinstance(value, ParseResult):
        return ParseResult(frozen, value.unreadable)
    return frozen


def _plain(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {key: _plain(child) for key, child in value.items()}
    if isinstance(value, tuple):
        return [_plain(child) for child in value]
    return value


def _record_dict(record: Any) -> dict[str, Any]:
    return {
        definition.name: _plain(getattr(record, definition.name))
        for definition in dataclass_fields(record)
    }


@dataclass(frozen=True)
class CapturedTask:
    """One task Ansible actually ran, as the callback saw it.

    `fields` holds only the values an intent adapter claimed for this action.
    `arg_keys` holds the argument names, which is what classification needs.
    A task's full argument dictionary is never stored.
    """

    sequence: int
    action: str
    host: str
    play: str = ""
    task_name: str = ""
    task_uuid: str = ""
    source: str = ""
    timestamp: str = ""  # Legacy alias for callback receipt, never a mutation start.
    started_at: str | None = None
    ended_at: str | None = None
    started_monotonic: float | None = None
    ended_monotonic: float | None = None
    start_status: str = "missing"
    delegated_to: str | None = None
    inventory_host: str = ""
    arg_keys: tuple[str, ...] = ()
    fields: Mapping[str, Any] = field(default_factory=dict)
    args_available: bool = True
    check_mode: bool = False
    loop_index: int | None = None
    changed: bool = False
    failed: bool = False
    skipped: bool = False
    unreachable: bool = False
    ignored: bool = False

    def __post_init__(self) -> None:
        object.__setattr__(self, "fields", _freeze_mapping(self.fields))

    def to_dict(self) -> dict[str, Any]:
        return _record_dict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> CapturedTask:
        payload = dict(data)
        payload["arg_keys"] = tuple(payload.get("arg_keys", ()))
        return cls(**payload)


@dataclass(frozen=True)
class NeighborIntent:
    """What the automation expressed about one BGP neighbor on one device."""

    device: str
    peer: str
    local_as: int | None = None
    remote_as: int | None = None
    present: bool | None = None
    enabled: bool | None = None
    ipv4_unicast: bool = True
    sources: tuple[int, ...] = ()
    cell: Cell = field(kw_only=True)

    @property
    def subject(self):
        return SubjectKey(self.device, self.cell, self.peer)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["sources"] = list(self.sources)
        data["cell"] = self.cell.to_dict()
        return data


def _read_identity(device: str, platform: str, read_id: str, cell: Cell,
                   parameters: Mapping[str, str]) -> str:
    parts = (device, platform, read_id, repr(cell.dimensions),
             *(part for pair in sorted(parameters.items()) for part in pair))
    encoded = b"".join(len(part.encode()).to_bytes(8, "big") + part.encode() for part in parts)
    return hashlib.sha256(encoded).hexdigest()[:16]


@dataclass(frozen=True)
class ReadInstance:
    """One exact device request sealed before observation begins."""

    read: str
    device: str
    platform: str
    read_id: str
    cell: Cell
    parameters: Mapping[str, str]
    command: str

    def __post_init__(self) -> None:
        object.__setattr__(self, "parameters", _freeze_mapping(self.parameters))
        if isinstance(self.cell, Mapping):
            object.__setattr__(self, "cell", Cell.from_dict(self.cell))

    @classmethod
    def create(cls, device: str, platform: str, read_id: str, cell: Cell,
               parameters: Mapping[str, str], command: str) -> ReadInstance:
        identity = _read_identity(device, platform, read_id, cell, parameters)
        return cls(identity, device, platform, read_id, cell, parameters, command)

    def to_dict(self) -> dict[str, Any]:
        result = _record_dict(self)
        result["cell"] = self.cell.to_dict()
        return result

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ReadInstance:
        instance = cls(**data)
        expected = _read_identity(instance.device, instance.platform, instance.read_id,
                                  instance.cell, instance.parameters)
        if instance.read != expected:
            raise ValueError(f"read {instance.read_id!r} identity does not match its request")
        return instance


@dataclass(frozen=True)
class Obligation:
    """One thing that must be true on the network for the intent to have worked."""

    obligation_id: str
    device: str
    kind: str
    peer: str
    expected: Mapping[str, Any] = field(default_factory=dict)
    required_samples: int | None = None
    cell: Cell = field(kw_only=True)
    category: str = field(kw_only=True)
    rows: tuple[Row | SetRow, ...] = ()
    reads: tuple[str, ...] = ()

    @property
    def subject(self):
        return SubjectKey(self.device, self.cell, self.peer)

    def __post_init__(self) -> None:
        object.__setattr__(self, "expected", _freeze_mapping(self.expected))
        object.__setattr__(self, "reads", tuple(self.reads))
        if isinstance(self.cell, Mapping):
            object.__setattr__(self, "cell", Cell.from_dict(self.cell))
        object.__setattr__(self, "rows", tuple(
            row_from_dict(row) if isinstance(row, Mapping) else row for row in self.rows))

    def to_dict(self) -> dict[str, Any]:
        result = _record_dict(self)
        result["cell"] = self.cell.to_dict()
        result["rows"] = [row.to_dict() for row in self.rows]
        return result


@dataclass(frozen=True)
class Acquisition:
    """One normalized read and its controller bracket in a complete round."""

    round: int
    value: Mapping[str, Any]
    timing: Mapping[str, Any]

    def __post_init__(self) -> None:
        object.__setattr__(self, "value", _freeze_mapping(self.value))
        object.__setattr__(self, "timing", _freeze_mapping(self.timing))

    def to_dict(self) -> dict[str, Any]:
        return _record_dict(self)


@dataclass(frozen=True)
class Observation:
    """The completed acquisitions for one sealed read, without derived claims."""

    read: str
    device: str
    pack: str
    pack_version: str
    rounds: tuple[Acquisition, ...]
    error: str | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "rounds", tuple(
            Acquisition(**item) if isinstance(item, Mapping) else item for item in self.rounds))

    def to_dict(self) -> dict[str, Any]:
        return {"read": self.read, "device": self.device, "pack": self.pack,
                "pack_version": self.pack_version,
                "rounds": [item.to_dict() for item in self.rounds], "error": self.error}


@dataclass(frozen=True)
class Finding:
    """The verdict for one obligation."""

    obligation_id: str
    device: str
    status: str
    code: str | None = None
    detail: str = ""
    evidence_basis: str = "none"
    evidence_scope: str = "none"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
