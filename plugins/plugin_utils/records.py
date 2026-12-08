# SPDX-License-Identifier: GPL-3.0-or-later
"""The record shapes converg persists and reasons about.

Every record is a frozen dataclass so a value cannot be edited in place after a
decision has been based on it. Records convert to and from plain dictionaries
because the spool stores canonical JSON, not pickled objects.
"""
from __future__ import annotations

import hashlib
import json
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
    Unreadable,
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
    if type(value) is dict and all(  # pylint: disable=unidiomatic-typecheck
        type(key) is str and (item is None or type(item) in (str, int, bool, float))  # pylint: disable=unidiomatic-typecheck
        for key, item in value.items()
    ):
        frozen = MappingProxyType(dict(value.items()))
    else:
        frozen = _freeze(deepcopy(_plain(value)))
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
    resolved_action: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "fields", _freeze_mapping(self.fields))

    def to_dict(self) -> dict[str, Any]:
        return _record_dict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> CapturedTask:
        payload = dict(data)
        payload["arg_keys"] = tuple(payload.get("arg_keys", ()))
        return cls(**payload)


def _read_identity(device: str, platform: str, read_id: str, cell: Cell,
                   parameters: Mapping[str, str], derivation: Mapping[str, Any] | None = None) -> str:
    parts = (device, platform, read_id, repr(cell.dimensions),
             *(part for pair in sorted(parameters.items()) for part in pair))
    if derivation is not None:
        # A template's identity covers where and how its parameters are derived.
        parts += ("derivation", json.dumps(_plain(derivation), sort_keys=True, separators=(",", ":")))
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
    # A template: parameters are resolved at observe from another device's facts.
    derivation: Mapping[str, Any] | None = None
    # A concrete instance resolved from these sealed templates.
    templates: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "parameters", _freeze_mapping(self.parameters))
        if isinstance(self.cell, Mapping):
            object.__setattr__(self, "cell", Cell.from_dict(self.cell))
        object.__setattr__(self, "templates", tuple(self.templates))
        if self.derivation is not None:
            derivation = _plain(self.derivation)
            source = derivation.get("source") if isinstance(derivation, Mapping) else None
            mapping = derivation.get("map") if isinstance(derivation, Mapping) else None
            if (set(derivation) != {"source", "map"} or not isinstance(source, Mapping)
                    or set(source) != {"device", "category", "cell"}
                    or not all(isinstance(source[name], str) and source[name] for name in ("device", "category"))
                    or not isinstance(source["cell"], Mapping) or not isinstance(mapping, Mapping) or not mapping
                    or not all(isinstance(key, str) and key and isinstance(value, str) and value
                               for key, value in mapping.items())
                    or self.parameters or self.templates):
                raise ValueError(f"read {self.read_id!r} has a malformed derivation")
            object.__setattr__(self, "derivation", _freeze(deepcopy(derivation)))
        if any(not isinstance(item, str) or not item for item in self.templates) or (
                list(self.templates) != sorted(set(self.templates))):
            raise ValueError(f"read {self.read_id!r} has malformed template references")

    @classmethod
    def create(cls, device: str, platform: str, read_id: str, cell: Cell,
               parameters: Mapping[str, str], command: str, *,
               derivation: Mapping[str, Any] | None = None, templates: tuple[str, ...] = ()) -> ReadInstance:
        identity = _read_identity(device, platform, read_id, cell, parameters, derivation)
        return cls(identity, device, platform, read_id, cell, parameters, command, derivation, templates)

    def to_dict(self) -> dict[str, Any]:
        result = _record_dict(self)
        result["cell"] = self.cell.to_dict()
        # Emitted only when set, so plans without derived reads keep their bytes.
        if self.derivation is None:
            result.pop("derivation")
        if not self.templates:
            result.pop("templates")
        return result

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ReadInstance:
        instance = cls(**data)
        expected = _read_identity(instance.device, instance.platform, instance.read_id,
                                  instance.cell, instance.parameters, instance.derivation)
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
        return {
            "obligation_id": self.obligation_id, "device": self.device, "kind": self.kind, "peer": self.peer,
            "expected": _plain(self.expected), "required_samples": self.required_samples, "cell": self.cell.to_dict(),
            "category": self.category, "rows": [row.to_dict() for row in self.rows], "reads": _plain(self.reads),
        }


@dataclass(frozen=True)
class Acquisition:
    """One normalized read and its controller bracket in a complete round."""

    round: int
    value: Mapping[str, Any]
    timing: Mapping[str, Any]

    def __post_init__(self) -> None:
        value = _freeze_mapping(self.value)
        if isinstance(value, ParseResult) and value.unreadable:
            value = ParseResult(value.value, canonical_unreadable(value.unreadable))
        object.__setattr__(self, "value", value)
        object.__setattr__(self, "timing", _freeze_mapping(self.timing))

    def to_dict(self) -> dict[str, Any]:
        result = _record_dict(self)
        parts = getattr(self.value, "unreadable", ())
        if parts:
            result["parts"] = canonical_parts(parts)
        return result

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> Acquisition:
        payload = dict(data)
        if "parts" in payload:
            parts = parts_from_dict(payload.pop("parts"))
            payload["value"] = ParseResult(payload["value"], parts)
        return cls(**payload)


def _part_dict(part) -> dict[str, Any]:
    return {"key": part.key, "fields": None if part.fields is None else sorted(part.fields),
            "reason": part.reason, "text": part.text, "closes": part.closes, "detail": part.detail}


def canonical_unreadable(parts) -> tuple[Unreadable, ...]:
    """Use the same unique ordering for live judgements and stored replay."""
    import json

    return tuple(sorted(set(parts), key=lambda part: json.dumps(
        _part_dict(part), sort_keys=True, separators=(",", ":"))))


def canonical_parts(parts) -> list[dict[str, Any]]:
    return [_part_dict(part) for part in canonical_unreadable(parts)]


def parts_from_dict(value) -> tuple[Unreadable, ...]:
    """Check the wire shape before converting containers or normalizing order."""
    if not isinstance(value, list) or not value:
        raise ValueError("INTEGRITY_FAILED: parts-list: expected a nonempty list")
    parts = []
    for item in value:
        if not isinstance(item, Mapping) or set(item) != {"key", "fields", "reason", "text", "closes", "detail"}:
            raise ValueError("INTEGRITY_FAILED: parts-shape: expected exactly the Unreadable fields")
        if any(not isinstance(item[name], str) for name in ("key", "reason", "text", "closes", "detail")):
            raise ValueError("INTEGRITY_FAILED: parts-types: metadata must be strings")
        fields = item["fields"]
        if fields is not None and (
                not isinstance(fields, list) or not fields
                or any(not isinstance(name, str) or not name for name in fields)
                or fields != sorted(set(fields))):
            raise ValueError("INTEGRITY_FAILED: parts-fields-order: expected nonempty sorted unique fields or null")
        parts.append(Unreadable(**{**item, "fields": None if fields is None else frozenset(fields)}))
    if len(set(parts)) != len(parts):
        raise ValueError("INTEGRITY_FAILED: parts-duplicates: repeated unreadable part")
    if value != canonical_parts(parts):
        raise ValueError("INTEGRITY_FAILED: parts-order: parts are not in canonical order")
    return tuple(parts)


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
            Acquisition.from_dict(item) if isinstance(item, Mapping) else item for item in self.rounds))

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
