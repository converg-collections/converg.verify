# SPDX-License-Identifier: GPL-3.0-or-later
"""The record shapes converg persists and reasons about.

Every record is a frozen dataclass so a value cannot be edited in place after a
decision has been based on it. Records convert to and from plain dictionaries
because the spool stores canonical JSON, not pickled objects.
"""
from __future__ import annotations

from collections.abc import Mapping
from copy import deepcopy
from dataclasses import asdict, dataclass, field
from dataclasses import fields as dataclass_fields
from types import MappingProxyType
from typing import Any

SCHEMA_VERSION = "converg.v1"


def _freeze(value: Any) -> Any:
    if isinstance(value, Mapping):
        return MappingProxyType({key: _freeze(child) for key, child in value.items()})
    if isinstance(value, (list, tuple)):
        return tuple(_freeze(child) for child in value)
    return value


def _freeze_mapping(value: Mapping[str, Any]) -> Mapping[str, Any]:
    return _freeze(deepcopy(dict(value)))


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
    timestamp: str = ""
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

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["sources"] = list(self.sources)
        return data


@dataclass(frozen=True)
class Obligation:
    """One thing that must be true on the network for the intent to have worked."""

    obligation_id: str
    device: str
    kind: str
    peer: str
    expected: Mapping[str, Any] = field(default_factory=dict)
    required_samples: int | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "expected", _freeze_mapping(self.expected))

    def to_dict(self) -> dict[str, Any]:
        return _record_dict(self)


@dataclass(frozen=True)
class Observation:
    """What a pack read back from one device, normalized."""

    obligation_id: str
    device: str
    pack: str
    pack_version: str
    value: Mapping[str, Any] = field(default_factory=dict)
    samples: int = 0
    error: str | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "value", _freeze_mapping(self.value))

    def to_dict(self) -> dict[str, Any]:
        return _record_dict(self)


@dataclass(frozen=True)
class Finding:
    """The verdict for one obligation."""

    obligation_id: str
    device: str
    status: str
    code: str | None = None
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
