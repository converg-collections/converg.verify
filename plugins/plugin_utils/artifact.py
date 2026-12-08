# SPDX-License-Identifier: GPL-3.0-or-later
"""Write normalized evidence and project the small public result.

The file is created exclusively and never replaced. Its SHA-256 digest lets a
consumer prove that the file bytes have not changed since the digest was
recorded. The digest is not a signature and does not prove who produced the
file.
"""
from __future__ import annotations

import functools
import hashlib
import json
import math
import os
import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ansible_collections.converg.verify.plugins.plugin_utils import (
    bindings,
    categories,
    engine,
    packs,
    preservation,
    verdict,
)
from ansible_collections.converg.verify.plugins.plugin_utils import coverage as coverage_record
from ansible_collections.converg.verify.plugins.plugin_utils import (
    obligations as obligations_module,
)
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import readable_cells
from ansible_collections.converg.verify.plugins.plugin_utils.contract import Cell, values_equal
from ansible_collections.converg.verify.plugins.plugin_utils.evidence_text import (
    UNSAFE_MESSAGE as _UNSAFE_MESSAGE,
)
from ansible_collections.converg.verify.plugins.plugin_utils.parts import validate_parts
from ansible_collections.converg.verify.plugins.plugin_utils.records import (
    SCHEMA_VERSION,
    Obligation,
)
from ansible_collections.converg.verify.plugins.plugin_utils.timing import (
    valid_read_timing,
)
from ansible_collections.converg.verify.plugins.plugin_utils.verdict import CODE_PRECEDENCE

_BODY_FIELDS = frozenset({"intent", "obligations", "observations", "reads", "required_samples"})
_READ_FIELDS = frozenset({"read", "device", "platform", "read_id", "cell", "parameters", "command"})
_OBLIGATION_FIELDS = frozenset(
    {
        "obligation_id",
        "device",
        "kind",
        "peer",
        "expected",
        "required_samples",
        "reads",
        "cell",
        "category",
        "rows",
    }
)
_OBSERVATION_FIELDS = frozenset({
    "read", "device", "pack", "pack_version", "rounds", "error",
})
_ACQUISITION_FIELDS = frozenset({"round", "value", "timing"})
_AGE_FIELDS = frozenset({
    "seconds", "semantics", "granularity_seconds", "certified", "basis", "transition_epoch",
})
_RUNTIME_FIELDS = frozenset({"ansible_core", "collection"})
_COUNT_FIELDS = frozenset({"tasks", "obligations", "observations"})
_SAFE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}")
_RUN_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
_OBLIGATION_ID = re.compile(r"[0-9a-f]{16}")
_VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+")
_SHA256 = re.compile(r"[0-9a-f]{64}")


class ArtifactError(Exception):
    """The evidence file could not be validated or written safely."""


def _artifact_boundary(function):
    """Raise ArtifactError for any malformed input that a public entry point did not name itself.

    A value nested too deep to walk is malformed too: JSON reads it, but walking it raises
    RecursionError.
    """
    @functools.wraps(function)
    def checked(*args, **kwargs):
        try:
            return function(*args, **kwargs)
        except (ValueError, TypeError, KeyError, AttributeError, RecursionError) as error:
            raise ArtifactError(f"the evidence inputs are malformed ({type(error).__name__})") from error
    return checked


@dataclass(frozen=True)
class WrittenArtifact:
    path: Path
    digest: str
    vendors: tuple[str, ...] = ()
    # What a reader of these bytes may show; the bytes themselves are the decision's.
    reading: dict | None = None


def _mapping(
    value: Any,
    label: str,
    fields: frozenset[str],
    *,
    allow_subset: bool = False,
) -> Mapping[str, Any]:
    if type(value) is dict:  # pylint: disable=unidiomatic-typecheck
        actual = value.keys()
    elif isinstance(value, Mapping):
        actual = set(value)
    else:
        raise ArtifactError(f"{label} must be an object")
    valid = actual <= fields if allow_subset else actual == fields
    if not valid:
        raise ArtifactError(
            f"{label} has invalid fields: expected {sorted(fields)!r}"
        )
    return value


def _list(value: Any, label: str) -> list[Any]:
    if not isinstance(value, list):
        raise ArtifactError(f"{label} must be a list")
    return value


def _safe_text(value: Any, label: str, *, pattern: re.Pattern[str] = _SAFE_ID) -> str:
    if not isinstance(value, str) or pattern.fullmatch(value) is None:
        raise ArtifactError(f"{label} is not a safe identifier")
    return value


def _safe_message(value: Any, label: str, *, allow_empty: bool = False) -> str:
    if (
        not isinstance(value, str)
        or (not allow_empty and not value)
        or len(value) > 1_024
        or "\n" in value
        or "\r" in value
        or "{" in value
        or "}" in value
        or _UNSAFE_MESSAGE.search(value) is not None
    ):
        raise ArtifactError(f"{label} is not safe evidence text")
    return value


def _integer(value: Any, label: str, *, minimum: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise ArtifactError(f"{label} must be an integer of at least {minimum}")
    return value


def _validate_intent(value: Any, index: int) -> None:
    label = f"body.intent[{index}]"
    if isinstance(value, Mapping) and "category" in value:
        from ansible_collections.converg.verify.plugins.plugin_utils.categories import get
        from ansible_collections.converg.verify.plugins.plugin_utils.contract import (
            STATE_SEMANTICS,
            Kind,
            SubjectKey,
        )

        # merged is implicit; any other stored state must be one the contract executes.
        item = _mapping(value, label, frozenset({
            "category", "subject", "platform", "assertions", "sources"})
            | ({"state"} if "state" in value else frozenset())
            | ({"resets"} if "resets" in value else frozenset())
            | ({"block"} if "block" in value else frozenset()))
        if "state" in item and (item["state"] == "merged" or not isinstance(item["state"], str)
                                or not getattr(STATE_SEMANTICS.get(item["state"]), "admitted_kinds", ())):
            raise ArtifactError(f"{label}.state is not an admitted resource state")
        if not isinstance(item["category"], str) or item["category"] not in categories.REGISTRY:
            raise ArtifactError(f"{label}.category is not a registered category")
        if not isinstance(item["platform"], str) or item["platform"] not in packs.names():
            raise ArtifactError(f"{label}.platform is not supported")
        category = get(item["category"])
        if "block" in item:
            dimensions = _list(item["block"], label + ".block")
            if (item.get("state") not in {"replaced", "overridden"}
                    or not all(isinstance(name, str) for name in dimensions)
                    or len(set(dimensions)) != len(dimensions) or not set(dimensions) <= set(category.cells)):
                raise ArtifactError(f"{label}.block must name distinct category cells under a replacing state")
        if "resets" in item:
            # Only a replaced expression resets, and it names its category's attributes once each.
            names = _list(item["resets"], label + ".resets")
            if (item.get("state") != "replaced" or not all(isinstance(name, str) for name in names)
                    or names != sorted(set(names))
                    or not set(names) <= {spec.name for spec in category.attributes}):
                raise ArtifactError(f"{label}.resets is not a sorted set of category attributes")
        subject = _mapping(item["subject"], label + ".subject", frozenset({"device", "cell", "key"}))
        _safe_text(subject["device"], label + ".device")
        _subject_key(category, subject["key"], label + ".key", allow_empty=bool(category.block_attributes))
        _cell_dimensions(subject["cell"], label + ".subject.cell")
        key = SubjectKey.from_dict(subject)
        try:
            bindings.require_cell(item["category"], item["platform"], key.cell)
        except ValueError as error:
            raise ArtifactError(f"{label}.subject.cell is not read for its category and platform") from error
        seen = set()
        for number, assertion in enumerate(_list(item["assertions"], label + ".assertions")):
            where = f"{label}.assertions[{number}]"
            _mapping(assertion, where, frozenset({"attribute", "value", "polarity"}))
            if not isinstance(assertion["attribute"], str) or not isinstance(assertion["polarity"], str):
                raise ArtifactError(f"{where} must name its attribute and polarity as text")
            try:
                spec = category.attribute(assertion["attribute"])
                engine.admission(category, bindings.get(item["category"], item["platform"]),
                                 spec.name, platform=item["platform"])
            except ValueError as error:
                raise ArtifactError(f"{where}.attribute is not admitted for {item['category']} "
                                    f"on {item['platform']}") from error
            if subject["key"] == "" and spec.name not in category.block_attributes:
                raise ArtifactError(f"{label} empty subject key may name only block attributes")
            if (spec.name in seen or assertion["polarity"] not in {"asserted", "default", "absent"}
                    or not spec.domain(assertion["value"])):
                raise ArtifactError("invalid admitted assertion")
            if assertion["polarity"] == "absent" and spec.kind not in {Kind.PRESENCE, Kind.SEQUENCE}:
                raise ArtifactError("absence is a presence or sequence claim")
            seen.add(spec.name)
        for source in _list(item["sources"], label + ".sources"):
            _integer(source, label + ".source", minimum=1)
        return
    raise ArtifactError(f"{label} must be an AssertionSet")


def _cell_dimensions(value, label):
    """A stored cell is an object; the read declarations then decide which cells exist."""
    if not isinstance(value, Mapping):
        raise ArtifactError(f"{label} must be an object")


def _subject_key(category, key, label, *, allow_empty=False):
    if allow_empty and key == "":
        return
    if not isinstance(key, str) or not category.key_domain(key):
        raise ArtifactError(f"{label} is outside the category key domain")


def _key_for_cell(key, cell, label):
    dimensions = {name for name, _value in cell.dimensions}
    candidates = [category for category in categories.REGISTRY.values()
                  if set(category.cells) == dimensions]
    if not isinstance(key, str) or not any(category.key_domain(key) for category in candidates):
        raise ArtifactError(f"{label} is outside the cell key domain")


def _validate_expected_scalar(value: Any, label: str) -> None:
    if value is not None and type(value) not in (str, bool, int, float):
        raise ArtifactError(f"{label} must be a JSON scalar")
    if isinstance(value, str):
        _safe_message(value, label, allow_empty=True)
    if isinstance(value, float) and not math.isfinite(value):
        raise ArtifactError(f"{label} must be finite")


def _validate_expected_entry_value(value: Any, label: str, depth: int = 0) -> None:
    """Entry values may nest lists three levels deep, but never mappings."""
    if isinstance(value, list):
        if depth >= 3:
            raise ArtifactError(f"{label} exceeds three nested lists")
        for number, item in enumerate(value):
            _validate_expected_entry_value(item, f"{label}[{number}]", depth + 1)
    else:
        _validate_expected_scalar(value, label)


def _validate_expected(value: Any, label: str) -> None:
    if not isinstance(value, Mapping):
        raise ArtifactError(f"{label} must be an object")
    for key, expected in value.items():
        _safe_text(key, f"{label} key")
        child = f"{label}.{key}"
        if not isinstance(expected, list):
            _validate_expected_scalar(expected, child)
            continue
        mappings = bool(expected) and isinstance(expected[0], Mapping)
        for number, item in enumerate(expected):
            leaf = f"{child}[{number}]"
            if isinstance(item, Mapping) != mappings:
                raise ArtifactError(f"{child} must contain only scalars or only flat mappings")
            if mappings:
                for name, scalar in item.items():
                    _safe_text(name, f"{leaf} key")
                    _validate_expected_entry_value(scalar, f"{leaf}.{name}")
            else:
                _validate_expected_scalar(item, leaf)


def _validate_read(value: Any, index: int) -> tuple[str, str]:
    label = f"body.reads[{index}]"
    extra = (set(value) & {"derivation", "templates"}) if isinstance(value, Mapping) else set()
    item = _mapping(value, label, _READ_FIELDS | extra)
    identity = _safe_text(item["read"], f"{label}.read", pattern=_OBLIGATION_ID)
    device = _safe_text(item["device"], f"{label}.device")
    if item["platform"] not in packs.names():
        raise ArtifactError(f"{label}.platform is not supported")
    _safe_text(item["read_id"], f"{label}.read_id")
    cell = item["cell"]
    if not isinstance(cell, Mapping) or not bindings.readable_cell(Cell.from_dict(cell)):
        raise ArtifactError(f"{label}.cell is not readable")
    parameters = item["parameters"]
    if not isinstance(parameters, Mapping):
        raise ArtifactError(f"{label}.parameters must be an object")
    for key, parameter in parameters.items():
        _safe_text(key, f"{label}.parameters key")
        _safe_message(parameter, f"{label}.parameters value")
    declared = bindings.declared_read(item["platform"], item["read_id"], Cell.from_dict(cell))
    for template in _list(item.get("templates", []), f"{label}.templates"):
        _safe_text(template, f"{label}.templates id", pattern=_OBLIGATION_ID)
    if "derivation" in item:
        _validate_derivation(item, declared, label)
        return device, identity
    try:
        if declared is None or item["command"] != declared.command_for(parameters, Cell.from_dict(cell)):
            raise ArtifactError(f"{label}.command differs from its declaration")
    except (TypeError, ValueError) as error:
        raise ArtifactError(f"{label}.parameters differ from their declaration: {error}") from error
    return device, identity


def _validate_derivation(item: Mapping[str, Any], declared: Any, label: str) -> None:
    """A template carries its declared command and no parameters; its source names declared cells."""
    derivation = _mapping(item["derivation"], f"{label}.derivation", frozenset({"source", "map"}))
    source = _mapping(derivation["source"], f"{label}.derivation.source", frozenset({"device", "category", "cell"}))
    _safe_text(source["device"], f"{label}.derivation.device")
    if source["category"] not in categories.REGISTRY:
        raise ArtifactError(f"{label}.derivation.category is not a registered category")
    if not isinstance(source["cell"], Mapping) or not bindings.readable_cell(Cell.from_dict(source["cell"])):
        raise ArtifactError(f"{label}.derivation.cell is not readable")
    if (declared is None or item["parameters"] or item["command"] != declared.command
            or derivation["map"] != dict(declared.derived)):
        raise ArtifactError(f"{label} template differs from its declaration")


def _validate_obligation(value: Any, index: int, reads: set[tuple[str, str]]) -> Obligation:
    label = f"body.obligations[{index}]"
    item = _mapping(value, label, _OBLIGATION_FIELDS)
    kinds = {kind.name for category in categories.REGISTRY.values() for kind in category.kinds}
    if not isinstance(item["kind"], str) or item["kind"] not in kinds:
        raise ArtifactError(f"{label}.kind is not a supported obligation")
    if not isinstance(item["category"], str) or item["category"] not in categories.REGISTRY:
        raise ArtifactError(f"{label}.category is not a registered category")
    _cell_dimensions(item["cell"], f"{label}.cell")
    if not isinstance(item["expected"], Mapping):
        raise ArtifactError(f"{label}.expected must be an object")
    rows = _list(item["rows"], f"{label}.rows")
    if not all(isinstance(row, Mapping) for row in rows):
        raise ArtifactError(f"{label}.rows must hold only objects")
    try:
        obligation = Obligation(**dict(item))
        category = categories.get(obligation.category)
        category.kind(obligation.kind)
        if not any(read.matches(obligation.cell)
                   for binding in bindings.for_category(category.name) for read in binding.reads):
            raise ValueError("unsupported obligation cell")
        if not values_equal([row.to_dict() for row in obligation.rows],
                            [row.to_dict() for row in category.rows(obligation)]):
            raise ValueError("altered obligation rows")
    except (ValueError, TypeError, KeyError) as error:
        raise ArtifactError(str(error)) from error
    except AttributeError as error:
        # A row whose nested fields have the wrong types cannot be read back as a row.
        raise ArtifactError(f"{label}.rows hold a malformed row") from error
    _safe_text(item["obligation_id"], f"{label}.obligation_id", pattern=_OBLIGATION_ID)
    _safe_text(item["device"], f"{label}.device")
    for read in _list(item["reads"], f"{label}.reads"):
        _safe_text(read, f"{label}.reads id", pattern=_OBLIGATION_ID)
        if (item["device"], read) not in reads:
            raise ArtifactError(f"{label} read is not listed for its device")
    _subject_key(category, item["peer"], f"{label}.peer", allow_empty=True)
    _validate_expected(item["expected"], f"{label}.expected")
    for row in item["rows"]:
        if row.get("empty_detail") is not None:
            _safe_message(row["empty_detail"], f"{label}.empty_detail")
        expected = row.get("expected", {})
        for ref in ([row["evidence"]] if "evidence" in row else []) + (
                expected.get("inputs", []) if expected.get("kind") == "derived" else []):
            _validate_reference(ref, f"{label}.reference")
        if row.get("scope", {}).get("selection") is not None:
            _validate_selection(row["scope"]["selection"], f"{label}.selection")
    required = item["required_samples"]
    if required is not None:
        _integer(required, f"{label}.required_samples", minimum=1)
    return obligation


def _validate_reference(value: Any, label: str) -> None:
    """A sealed reference names a registered category, a readable cell and safe identifiers."""
    ref = _mapping(value, label, frozenset({"device", "category", "cell", "key", "field"}))
    _safe_text(ref["device"], f"{label}.device")
    _safe_text(ref["field"], f"{label}.field")
    if ref["category"] not in categories.REGISTRY:
        raise ArtifactError(f"{label}.category is not a registered category")
    if ref["key"] is not None:
        _safe_message(ref["key"], f"{label}.key")
    if not isinstance(ref["cell"], Mapping) or not bindings.readable_cell(Cell.from_dict(ref["cell"])):
        raise ArtifactError(f"{label}.cell is not readable")


def _validate_selection(value: Any, label: str) -> None:
    """Selection is structured sealed data; validate keys and leaves, never its JSON text."""
    if isinstance(value, Mapping):
        for key, child in value.items():
            _safe_message(key, label)
            _validate_selection(child, label)
    elif isinstance(value, (list, tuple)):
        for child in value:
            _validate_selection(child, label)
    else:
        _validate_expected_scalar(value, label)


def _validate_observation(value: Any, index: int, reads: Mapping[tuple[str, str], Any]) -> str:
    label = f"body.observations[{index}]"
    item = _mapping(value, label, _OBSERVATION_FIELDS)
    _safe_text(item["read"], f"{label}.read", pattern=_OBLIGATION_ID)
    _safe_text(item["device"], f"{label}.device")
    if (item["device"], item["read"]) not in reads:
        raise ArtifactError(f"{label} read is not listed for its device")
    pack = item["pack"]
    if not isinstance(pack, str):
        raise ArtifactError(f"{label}.pack is not a supported normalized pack")
    try:
        declaration = packs.for_pack(pack)
    except ValueError as error:
        raise ArtifactError(f"{label}.pack is not a supported normalized pack") from error
    _safe_text(item["pack_version"], f"{label}.pack_version", pattern=_VERSION)
    for number, captured in enumerate(_list(item["rounds"], f"{label}.rounds")):
        location = f"{label}.rounds[{number}]"
        fields = _ACQUISITION_FIELDS | ({"parts"} if isinstance(captured, Mapping) and "parts" in captured else set())
        acquisition = _mapping(captured, location, fields)
        _integer(acquisition["round"], f"{location}.round")
        if not valid_read_timing(acquisition["timing"]):
            raise ArtifactError(f"{location}.timing is invalid")
        read = reads[(item["device"], item["read"])]
        try:
            validate_parts(acquisition, read, declaration.platform)
            read.schema(acquisition["value"])
        except ValueError as error:
            raise ArtifactError(f"{location}.value: {error}") from error
    if item["error"] is not None:
        _safe_message(item["error"], f"{label}.error")
    return declaration.platform


def _validate_body(body: Any) -> tuple[str, ...]:
    optional = {"baseline", "proof", "envelope"} & set(body) if isinstance(body, Mapping) else set()
    document = _mapping(body, "body", _BODY_FIELDS | optional)
    _integer(document["required_samples"], "body.required_samples", minimum=1)
    if "proof" in document or "envelope" in document:
        _validate_proof_schema(document.get("proof"), document.get("envelope"))
    for index, item in enumerate(_list(document["intent"], "body.intent")):
        _validate_intent(item, index)
    reads = {_validate_read(item, index): bindings.read_for(
        item["platform"], item["read_id"], Cell.from_dict(item["cell"]))
        for index, item in enumerate(_list(document["reads"], "body.reads"))}
    obligations = [_validate_obligation(item, index, reads)
                   for index, item in enumerate(_list(document["obligations"], "body.obligations"))]
    from ansible_collections.converg.verify.plugins.plugin_utils.records import ReadInstance

    # Preserve structural diagnostics before checking the platform proof contract.
    # Malformed identities and semantic omissions share the public ArtifactError boundary.
    try:
        instances = tuple(ReadInstance.from_dict(item) for item in document["reads"])
        platforms = bindings.validate_platform_consistency(document["intent"], instances)
        for obligation in obligations:
            if obligation.device not in platforms:
                raise ValueError("obligation has no platform declaration")
            bindings.validate_kind_requirements(obligation, platforms[obligation.device], instances)
    except (ValueError, TypeError, KeyError) as error:
        raise ArtifactError(str(error)) from error
    vendors = set()
    for index, item in enumerate(_list(document["observations"], "body.observations")):
        platform = _validate_observation(item, index, reads)
        expected_pack = packs.for_platform(platforms[item["device"]])
        if (item["pack"], item["pack_version"]) != (expected_pack.name, expected_pack.version):
            raise ArtifactError(f"body.observations[{index}] pack identity differs from its declared platform")
        vendors.add(platform)
    for baseline in _list(document.get("baseline", []), "body.baseline"):
        from ansible_collections.converg.verify.plugins.plugin_utils.baseline import inspect

        if baseline["device"] not in {item["device"] for item in document["reads"]}:
            raise ArtifactError("baseline device is not in the plan")
        try:
            inspect(baseline)
        except (ValueError, TypeError, KeyError) as error:
            raise ArtifactError(str(error)) from error
    return tuple(sorted(vendors))


_HEX16 = re.compile(r"[0-9a-f]{16}")
_HEX32 = re.compile(r"[0-9a-f]{32}")
_EXPRESSION_ID = re.compile(r"e[1-9][0-9]{0,8}\.(?:0|[1-9][0-9]{0,8})")
_PROOF_FIELDS = frozenset({"version", "recipes", "tasks", "expressions", "contributions", "leaves", "fates", "gaps",
                           "build_problems", "resolutions", "problems", "source"})
_ENVELOPE_FIELDS = frozenset({"coverage", "problems", "devices", "packs", "sampling_policy", "reads"})
_LABEL_FIELDS = frozenset({"disposition", "reason"})
_PROOF_TASK_FIELDS = frozenset({"sequence", "action", "device", "label", "checks_skipped"})
_EXPRESSION_FIELDS = frozenset({"id", "sequence", "action", "ordinal", "entry", "index", "category", "subject",
                                "platform", "assertions", "sources", "state", "types"})
_CONTRIBUTION_FIELDS = frozenset({"id", "expression", "attribute", "component", "value", "polarity", "generation",
                                  "origins", "rule"})
_LEAF_FIELDS = frozenset({"id", "sequence", "action", "device", "path", "entry", "label"})
_FATE_FIELDS = frozenset({"contribution", "outcome", "cause", "key"})
_RESOLUTION_FIELDS = frozenset({"sequence", "path", "disposition", "reason", "cause", "support", "gaps", "detail"})
_CAUSE_FIELDS = frozenset({"sequence", "action", "expression", "entry", "key", "outcome"})
_SUPPORT_FIELDS = frozenset({"contribution", "recipe", "obligation", "field", "row"})
_SOURCE_RECORD_FIELDS = frozenset({"sequence", "sha256", "task"})


def _text_or_none(value: Any, label: str) -> None:
    if value is not None:
        _safe_text(value, label)


def _plain_value(value: Any, label: str, depth: int = 0) -> None:
    """A JSON-native value: scalars, lists and string-keyed objects, nested at most eight deep."""
    if depth > 8:
        raise ArtifactError(f"{label} nests too deeply")
    if value is None or type(value) in (str, bool, int):
        return
    if isinstance(value, Mapping):
        for key, child in value.items():
            if not isinstance(key, str):
                raise ArtifactError(f"{label} has a key that is not text")
            _plain_value(child, label, depth + 1)
    elif isinstance(value, list):
        for child in value:
            _plain_value(child, label, depth + 1)
    elif type(value) is not float:  # pylint: disable=unidiomatic-typecheck
        raise ArtifactError(f"{label} is not a JSON value")
    elif not math.isfinite(value):
        raise ArtifactError(f"{label} must be finite")


def _label(value: Any, label: str) -> None:
    item = _mapping(value, label, _LABEL_FIELDS)
    if item["disposition"] not in (None, "verified", "unclaimed", "blocking"):
        raise ArtifactError(f"{label}.disposition is not a coverage disposition")
    _text_or_none(item["reason"], f"{label}.reason")


def _proof_path(path, label, *, unclaimed):
    """Check a leaf name. EOS can name its password argument without recording its value."""
    if unclaimed and isinstance(path, str) and re.fullmatch(
        r"config\.(?:vrfs\[[0-9]{1,9}\]\.)?neighbor\[[0-9]{1,9}\]\.encryption_password\.password", path
    ):
        return
    _safe_message(path, label, allow_empty=unclaimed)


def _validate_proof_schema(section: Any, envelope: Any) -> None:
    """The strict shape of the proof section and the planned envelope an artifact carries.

    Only shape and types are checked here; `_validate_proof` checks what they mean.
    """
    if section is None or envelope is None:
        raise ArtifactError("body.proof and body.envelope must appear together")
    proof = _mapping(section, "body.proof", _PROOF_FIELDS)
    _safe_text(proof["version"], "body.proof.version")
    for name, version in _mapping(proof["recipes"], "body.proof.recipes", frozenset(proof["recipes"])).items():
        _safe_text(name, "body.proof.recipes key")
        _safe_text(version, "body.proof.recipes value")
    for index, item in enumerate(_list(proof["tasks"], "body.proof.tasks")):
        label = f"body.proof.tasks[{index}]"
        task = _mapping(item, label, _PROOF_TASK_FIELDS)
        _integer(task["sequence"], f"{label}.sequence", minimum=1)
        _safe_text(task["action"], f"{label}.action")
        _safe_text(task["device"], f"{label}.device")
        _label(task["label"], f"{label}.label")
        _text_or_none(task["checks_skipped"], f"{label}.checks_skipped")
    for index, item in enumerate(_list(proof["expressions"], "body.proof.expressions")):
        label = f"body.proof.expressions[{index}]"
        expression = _mapping(item, label, _EXPRESSION_FIELDS | (set(item) & {"resets", "block"})
                              if isinstance(item, Mapping) else _EXPRESSION_FIELDS)
        _safe_text(expression["id"], f"{label}.id", pattern=_EXPRESSION_ID)
        for name in ("sequence", "ordinal", "index"):
            _integer(expression[name], f"{label}.{name}", minimum=1 if name == "sequence" else 0)
        _safe_text(expression["action"], f"{label}.action")
        if expression["entry"] is not None:
            _safe_message(expression["entry"], f"{label}.entry")
        _safe_text(expression["state"], f"{label}.state")
        # An expression is an adapter's output before composition, so the composed-intent
        # rules (for example that only replaced resets) do not apply; its meaning is replayed.
        if expression["category"] not in categories.REGISTRY:
            raise ArtifactError(f"{label}.category is not a registered category")
        subject = _mapping(expression["subject"], f"{label}.subject", frozenset({"device", "cell", "key"}))
        _safe_text(subject["device"], f"{label}.subject.device")
        _plain_value(subject["cell"], f"{label}.subject.cell")
        _plain_value(subject["key"], f"{label}.subject.key")
        _safe_text(expression["platform"], f"{label}.platform")
        for assertion in _list(expression["assertions"], f"{label}.assertions"):
            item = _mapping(assertion, f"{label}.assertion", frozenset({"attribute", "value", "polarity"}))
            _safe_text(item["attribute"], f"{label}.assertion.attribute")
            _plain_value(item["value"], f"{label}.assertion.value")
            if item["polarity"] not in ("asserted", "absent", "default"):
                raise ArtifactError(f"{label}.assertion.polarity is not a polarity")
        for source in _list(expression["sources"], f"{label}.sources"):
            _integer(source, f"{label}.source", minimum=1)
        for name in ("resets", "block"):
            if name in expression and expression[name] is not None:
                for value in _list(expression[name], f"{label}.{name}"):
                    _safe_text(value, f"{label}.{name}")
        types = _mapping(expression["types"], f"{label}.types", frozenset(expression["types"]))
        if set(types) != {item["attribute"] for item in expression["assertions"]} or not set(types.values()) <= {
                "plain", "frozenset", "tuple", "dict"}:
            raise ArtifactError(f"{label}.types does not name each assertion's container")
    for index, item in enumerate(_list(proof["contributions"], "body.proof.contributions")):
        label = f"body.proof.contributions[{index}]"
        contribution = _mapping(item, label, _CONTRIBUTION_FIELDS)
        _safe_text(contribution["id"], f"{label}.id", pattern=_HEX16)
        _safe_text(contribution["expression"], f"{label}.expression", pattern=_EXPRESSION_ID)
        _safe_text(contribution["attribute"], f"{label}.attribute")
        _plain_value(contribution["component"], f"{label}.component")
        _plain_value(contribution["value"], f"{label}.value")
        if contribution["polarity"] not in ("asserted", "absent", "default"):
            raise ArtifactError(f"{label}.polarity is not a polarity")
        _integer(contribution["generation"], f"{label}.generation")
        for origin in _list(contribution["origins"], f"{label}.origins"):
            _safe_message(origin, f"{label}.origin")
        _text_or_none(contribution["rule"], f"{label}.rule")
    for index, item in enumerate(_list(proof["leaves"], "body.proof.leaves")):
        label = f"body.proof.leaves[{index}]"
        extra = (set(item) & {"requirement", "no_claim"}) if isinstance(item, Mapping) else set()
        if len(extra) != 1:
            raise ArtifactError(f"{label} must have a requirement or a no-claim")
        leaf = _mapping(item, label, _LEAF_FIELDS | extra)
        _integer(leaf["sequence"], f"{label}.sequence", minimum=1)
        _safe_text(leaf["action"], f"{label}.action")
        _safe_text(leaf["device"], f"{label}.device")
        # Capture uses the empty path for an unspellable key. Only a task-level gap is published.
        _proof_path(leaf["path"], f"{label}.path", unclaimed="no_claim" in leaf)
        if leaf["id"] != f"{leaf['sequence']}:{leaf['path']}":
            raise ArtifactError(f"{label}.id differs from its task and path")
        if leaf["entry"] is not None:
            _safe_message(leaf["entry"], f"{label}.entry")
        _label(leaf["label"], f"{label}.label")
        if "requirement" in leaf:
            requirement = _mapping(leaf["requirement"], f"{label}.requirement", frozenset({"role", "demands"}))
            _safe_text(requirement["role"], f"{label}.role")
            for demand in _list(requirement["demands"], f"{label}.demands"):
                _safe_text(demand, f"{label}.demand", pattern=_HEX16)
        else:
            declared = _mapping(leaf["no_claim"], f"{label}.no_claim", frozenset({"reason", "rule", "vaulted"}))
            _text_or_none(declared["reason"], f"{label}.no_claim.reason")
            _text_or_none(declared["rule"], f"{label}.no_claim.rule")
            if type(declared["vaulted"]) is not bool:  # pylint: disable=unidiomatic-typecheck
                raise ArtifactError(f"{label}.no_claim.vaulted must be a boolean")
    for index, item in enumerate(_list(proof["fates"], "body.proof.fates")):
        label = f"body.proof.fates[{index}]"
        fate = _mapping(item, label, _FATE_FIELDS)
        _safe_text(fate["contribution"], f"{label}.contribution", pattern=_HEX16)
        if fate["outcome"] not in ("live", "coalesced", "superseded", "reset", "retired"):
            raise ArtifactError(f"{label}.outcome is not a fate")
        if fate["cause"] is not None:
            _safe_text(fate["cause"], f"{label}.cause", pattern=_EXPRESSION_ID)
        if fate["key"] is not None:
            # A live key is the canonical JSON text of the value's component.
            try:
                component = json.loads(fate["key"]) if isinstance(fate["key"], str) else None
            except ValueError:
                component = None
            _plain_value(component, f"{label}.key")
            if not isinstance(fate["key"], str) or json.dumps(
                    component, sort_keys=True, separators=(",", ":")) != fate["key"]:
                raise ArtifactError(f"{label}.key is not the canonical text of a component")
    for index, item in enumerate(_list(proof["gaps"], "body.proof.gaps")):
        gap = _mapping(item, f"body.proof.gaps[{index}]", frozenset({"sequence", "attribute"}))
        _integer(gap["sequence"], f"body.proof.gaps[{index}].sequence", minimum=1)
        _safe_text(gap["attribute"], f"body.proof.gaps[{index}].attribute")
    for name in ("build_problems", "problems"):
        for problem in _list(proof[name], f"body.proof.{name}"):
            _safe_message(problem, f"body.proof.{name}")
    for index, item in enumerate(_list(proof["resolutions"], "body.proof.resolutions")):
        label = f"body.proof.resolutions[{index}]"
        resolution = _mapping(item, label, _RESOLUTION_FIELDS)
        _integer(resolution["sequence"], f"{label}.sequence", minimum=1)
        if resolution["path"] is not None:
            _proof_path(resolution["path"], f"{label}.path", unclaimed=resolution["disposition"] == "unclaimed")
        if resolution["disposition"] not in (None, "verified", "unclaimed", "blocking", "integrity"):
            raise ArtifactError(f"{label}.disposition is not a resolution")
        _text_or_none(resolution["reason"], f"{label}.reason")
        if resolution["cause"] is not None:
            cause = _mapping(resolution["cause"], f"{label}.cause", _CAUSE_FIELDS)
            _integer(cause["sequence"], f"{label}.cause.sequence", minimum=1)
            _safe_text(cause["expression"], f"{label}.cause.expression", pattern=_EXPRESSION_ID)
        for support in _list(resolution["support"], f"{label}.support"):
            bundle = _mapping(support, f"{label}.support", _SUPPORT_FIELDS)
            _safe_text(bundle["contribution"], f"{label}.support.contribution", pattern=_HEX16)
            _safe_text(bundle["recipe"], f"{label}.support.recipe")
            _safe_text(bundle["obligation"], f"{label}.support.obligation", pattern=_OBLIGATION_ID)
            _safe_text(bundle["field"], f"{label}.support.field")
            _safe_text(bundle["row"], f"{label}.support.row", pattern=_HEX32)
        for gap in _list(resolution["gaps"], f"{label}.gaps"):
            _safe_text(gap, f"{label}.gap")
        _safe_message(resolution["detail"], f"{label}.detail", allow_empty=True)
    source = _mapping(proof["source"], "body.proof.source", frozenset({"capture", "records"}))
    capture = _mapping(source["capture"], "body.proof.source.capture", frozenset({"record_count", "tasks_sha256"}))
    _integer(capture["record_count"], "body.proof.source.capture.record_count")
    _safe_text(capture["tasks_sha256"], "body.proof.source.capture.tasks_sha256", pattern=_SHA256)
    from ansible_collections.converg.verify.plugins.plugin_utils.proof import SOURCE_TASK_FIELDS

    for index, item in enumerate(_list(source["records"], "body.proof.source.records")):
        label = f"body.proof.source.records[{index}]"
        kept = _mapping(item, label, _SOURCE_RECORD_FIELDS)
        _integer(kept["sequence"], f"{label}.sequence", minimum=1)
        _safe_text(kept["sha256"], f"{label}.sha256", pattern=_SHA256)
        task = _mapping(kept["task"], f"{label}.task", frozenset(SOURCE_TASK_FIELDS))
        _safe_text(task["action"], f"{label}.task.action")
        _safe_text(task["host"], f"{label}.task.host")
        if task["inventory_host"]:
            _safe_text(task["inventory_host"], f"{label}.task.inventory_host")
        for flag in ("args_available", "check_mode", "failed", "skipped", "unreachable"):
            if type(task[flag]) is not bool:  # pylint: disable=unidiomatic-typecheck
                raise ArtifactError(f"{label}.task.{flag} must be a boolean")
        _mapping(task["fields"], f"{label}.task.fields", frozenset(task["fields"]))
        _plain_value(task["fields"], f"{label}.task.fields")
    plan = _mapping(envelope, "body.envelope", _ENVELOPE_FIELDS)
    for name in ("coverage", "problems", "devices", "reads"):
        _list(plan[name], f"body.envelope.{name}")
    for problem in plan["problems"]:
        item = _mapping(problem, "body.envelope.problems", frozenset({"code", "detail"}))
        _safe_text(item["code"], "body.envelope.problems.code")
        _safe_message(item["detail"], "body.envelope.problems.detail")
    for device in plan["devices"]:
        _safe_text(device, "body.envelope.devices")
    packs_map = _mapping(plan["packs"], "body.envelope.packs", frozenset(plan["packs"]))
    for device, platform in packs_map.items():
        _safe_text(device, "body.envelope.packs device")
        if platform not in packs.names():
            raise ArtifactError("body.envelope.packs names an unsupported platform")
    for name, value in _mapping(plan["sampling_policy"], "body.envelope.sampling_policy",
                                frozenset(plan["sampling_policy"])).items():
        _safe_text(name, "body.envelope.sampling_policy key")
        _plain_value(value, "body.envelope.sampling_policy value")
    for index, item in enumerate(plan["reads"]):
        _validate_read(item, index)


def _predates_contract() -> str:
    from ansible_collections.converg.verify.plugins.plugin_utils.proof import PROOF_VERSION

    return (f"artifact integrity failed: the evidence predates the {PROOF_VERSION} proof contract; "
            "capture the run again with this converg version")


def validate_concrete_reads(plan: Mapping[str, Any], reads: list, observations: list) -> None:
    """The evidence reads are the planned reads, then exactly the concrete derived reads.

    Repeated identities are refused before any lookup. The concrete reads are resolved
    again from the planned templates and the retained observations by the same code
    reconcile uses, and must equal the stored ones, each template's membership included.
    Without a template there is no concrete read.
    """
    from ansible_collections.converg.verify.plugins.plugin_utils import deciding, proof
    from ansible_collections.converg.verify.plugins.plugin_utils.records import ReadInstance

    planned = plan["reads"]
    for label, items in (("body.reads", reads), ("the planned reads", planned)):
        identities = [(item.get("device"), item.get("read")) if isinstance(item, Mapping) else None for item in items]
        if None in identities or len(set(identities)) != len(identities):
            raise ArtifactError(f"{label} repeat a read identity")
    if not proof.same(reads[:len(planned)], planned):
        raise ArtifactError("body.reads does not start with the planned reads")
    try:
        instances = [ReadInstance.from_dict(item) for item in planned]
    except (TypeError, ValueError, KeyError, AttributeError) as error:
        raise ArtifactError("the planned reads are not sealed reads") from error

    def observations_for(device):
        found = [item for item in observations if isinstance(item, Mapping) and item.get("device") == device]
        return found or None

    _resolved, concrete = deciding.derive_concrete(plan, instances, observations_for)
    derived = [item.to_dict() for device in sorted(concrete) for item in concrete[device]]

    def by_identity(items):
        return sorted(items, key=lambda item: (str(item.get("device")), str(item.get("read"))))

    if not proof.same(by_identity(reads[len(planned):]), by_identity(derived)):
        raise ArtifactError("the concrete derived reads differ from the planned templates and their observations")


def _validate_proof(decision: Any, body: Mapping[str, Any], capture: Any = None, run_id: str | None = None) -> dict:
    """Run the plan check on the plan view the evidence carries, as reading a plan does.

    Composition is replayed from the ledger, the retained source is compiled again, the
    intents and obligations are derived and compared, every leaf is resolved, coverage
    publication is checked, the planned reads are sealed again and the device order,
    packs and policy are checked. The concrete derived reads after the planned ones must
    be exactly what the planned templates and the retained observations give. Returns
    what a reader may show of the decision's coverage (`planning.reading`), which checks
    that the decision publishes the planned coverage first.
    """
    from ansible_collections.converg.verify.plugins.plugin_utils import deciding, proof

    coverage = getattr(decision, "coverage", None) or []
    status = getattr(decision, "status", None)
    if "proof" not in body:
        # The same rule as for a stored plan: a migrated verified row needs its proof.
        if any(isinstance(row, Mapping) and row.get("disposition") == "verified" and proof.is_migrated(row.get("action"))
               for row in coverage):
            raise ArtifactError(_predates_contract())
        return _reading({"coverage": coverage, "intents": body["intent"], "obligations": body["obligations"]},
                        status, coverage, capture, run_id)
    envelope = body["envelope"]
    view = {"proof": body["proof"], "intents": body["intent"], "obligations": body["obligations"],
            **{name: envelope[name] for name in deciding.ENVELOPE}}
    validate_concrete_reads(view, body["reads"], body["observations"])
    # The reader applies the publication rule: a passing decision publishes the planned
    # coverage with no planned problem, any other decision the planned coverage or none.
    shown = _reading(view, status, coverage, capture, run_id)
    # The obligation check reads the body's sample count and the plan check the planned
    # policy's, so the two must be one count.
    if not proof.same(body["required_samples"], envelope["sampling_policy"].get("required_samples")):
        raise ArtifactError("body.required_samples differs from the planned sampling policy")
    return shown


def _reading(view: Mapping[str, Any], status: Any, coverage: list, capture: Any, run_id: str | None) -> dict:
    """The one reader of plans and evidence (`planning.reading`), with artifact errors."""
    from ansible_collections.converg.verify.plugins.plugin_utils import planning

    try:
        return planning.reading(view, status=status, coverage=coverage, capture=capture, run_id=run_id)
    except planning.PlanIntegrityError as error:
        raise ArtifactError(f"{error}: {error.__cause__}" if error.__cause__ is not None else str(error)) from error


@_artifact_boundary
def read(decision: Any, body: Mapping[str, Any], *, capture: Any = None,
         run_id: str | None = None) -> tuple[tuple[str, ...], dict]:
    """Check a decision and its evidence body in full; return the vendors and the reading.

    Every path that reads evidence back goes through here. `capture` is the receipt
    `deciding.load_sealed` issues to decide and enforce: the evidence must then be the view
    of the plan it was issued for, and `run_id` when given must be that plan's run. Without
    it the reading is offline and shows only the labels the document itself can support.
    A decision must report it when the body's obligations differ from the ones its intents
    derive.
    """
    _decision, vendors, shown = _checked(decision, body, capture, run_id, recompute=False)
    return vendors, shown


def _checked(decision: Any, body: Mapping[str, Any], capture: Any, run_id: str | None, *,
             recompute: bool) -> tuple[Any, tuple[str, ...], dict]:
    """Check a decision and its evidence body in full; return the decision, vendors and reading.

    When the body's obligations differ from the ones its intents derive, writing refuses a
    decision that does not report it, and recomputing turns the decision into a FAIL with
    INTEGRITY_FAILED that claims no obligation proven. The proof and baseline checks then
    read that decision.
    """
    vendors = _validate_body(body)
    _validate_decision(decision)
    difference = _sealed_difference(body)
    if difference is not None:
        if recompute:
            decision = _integrity_failure(decision, difference)
        elif "INTEGRITY_FAILED" not in decision.codes:
            raise ArtifactError(f"the decision does not report that {difference}")
    shown = _validate_proof(decision, body, capture, run_id)
    _validate_baseline_replay(decision, body)
    return decision, vendors, shown


def _sealed_difference(body: Mapping[str, Any]) -> str | None:
    """Name the first way a validated body's obligations differ from its intents.

    The body's intents and sample count rebuild the obligations with the rule seal used. A
    difference is not a malformed body: it is an integrity failure that the result must report.
    """
    differences = obligations_module.sealed_differences(
        body["obligations"], body["intent"], body["required_samples"])
    return f"the sealed obligations differ from their intents: {differences[0]}" if differences else None


def _integrity_failure(decision: Any, detail: str) -> Any:
    """Return the decision as a FAIL that leads with INTEGRITY_FAILED for this detail.

    The obligations differ from the ones their intents derive, so no finding over them counts:
    each finding fails with this detail, and the scope claims no obligation proven.
    """
    from dataclasses import replace

    if "INTEGRITY_FAILED" in decision.codes:
        return decision
    codes = {*decision.codes, "INTEGRITY_FAILED"}
    return verdict.unproven(replace(decision, status="FAIL", summary=f"INTEGRITY_FAILED: {detail}",
                                    codes=[code for code in CODE_PRECEDENCE if code in codes],
                                    problems=[*decision.problems, ("INTEGRITY_FAILED", detail)]), detail)


def _validate_runtime(runtime: Any) -> None:
    values = _mapping(runtime, "runtime", _RUNTIME_FIELDS, allow_subset=True)
    for field_name, value in values.items():
        _safe_message(value, f"runtime.{field_name}")


def _finding_dimensions(finding):
    if finding["category"] is not None:
        return frozenset(categories.get(finding["category"]).cells)
    # An unread cell can have no resolved category. Its UNKNOWN outcome is checked
    # by preservation replay; any retained dimensions still name a declared cell.
    dimensions = frozenset(finding) & {name for category in categories.REGISTRY.values() for name in category.cells}
    if dimensions and not any(set(category.cells) == dimensions for category in categories.REGISTRY.values()):
        raise ArtifactError("unresolved preservation finding has invalid dimensions")
    return dimensions


def _validate_decision(decision: Any) -> None:
    status = getattr(decision, "status", None)
    codes = getattr(decision, "codes", None)
    summary = getattr(decision, "summary", None)
    if status not in {"PASS", "FAIL"} or not isinstance(codes, list):
        raise ArtifactError("decision status or failure codes are invalid")
    expected_codes = [code for code in CODE_PRECEDENCE if code in set(codes)]
    if codes != expected_codes:
        raise ArtifactError("decision failure codes are unknown, duplicated, or out of order")
    if status == "PASS" and codes:
        raise ArtifactError("a passing decision cannot carry failure codes")
    if status == "FAIL" and not codes:
        raise ArtifactError("a failing decision must carry a failure code")
    report = getattr(decision, "preservation", None)
    if report is not None:
        try:
            domains = preservation.validate_result(report, status, codes)
            for device, peers in report["context"]["excluded"].items():
                _safe_text(device, "preservation.excluded.device")
                for peer in peers:
                    if not any(category.key_domain(peer) for category, _cell in domains):
                        raise ArtifactError("preservation.excluded.peer is outside the category key domain")
            for subject in report["context"].get("subjects", []):
                _key_for_cell(subject["key"], Cell.from_dict(subject["cell"]), "preservation.subject.key")
            for cell in report["cells"]:
                dimensions = set(cell) & {name for category in categories.REGISTRY.values() for name in category.cells}
                if not any(set(category.cells) == dimensions for category in categories.REGISTRY.values()):
                    raise ArtifactError("preservation cell has no declared dimensions")
                _mapping(cell, "preservation.cell", frozenset({"device", "population"}) | dimensions)
                _safe_text(cell["device"], "preservation.cell.device")
                # Look only at declared dimension names. Reading "everything else"
                # would make this check reject junk keys too, which is the field
                # check's job and would leave that property unproven.
                names = {key for declared in readable_cells()
                         for key, _value in declared.dimensions}
                dimensions = {key: value for key, value in cell.items() if key in names}
                if not bindings.readable_cell(Cell.from_dict(dimensions)):
                    raise ArtifactError("preservation cell is outside the supported read scope")
            for hole in report["open"]:
                _mapping(hole, "preservation.open", frozenset({
                    "reason", "detail", "closing_evidence",
                }))
                _safe_message(hole["detail"], "preservation.open.detail")
                _safe_message(hole["closing_evidence"], "preservation.open.closing_evidence")
            for finding in report["findings"]:
                _mapping(finding, "preservation.finding", frozenset({
                    "claim_class", "category", "device", "peer", "status",
                    "detail", "healthy_at_start", "claim", "evidence", "in_scope", "exclusion_reason",
                    "evidence_scope",
                }) | _finding_dimensions(finding))
                evidence = _mapping(finding["evidence"], "preservation.evidence", frozenset({
                    "started_monotonic", "read_timing", "age", "state", "age_bounds_seconds",
                    "window_bounds_seconds", "clock_skew_bound_seconds", "counter", "fields",
                }) | (set(finding["evidence"]) & {"anchor", "clock_drift_bound_ppm", "unreadable", "baseline"}))
                if evidence["age"] is not None:
                    _mapping(evidence["age"], "preservation.age", _AGE_FIELDS | (
                        {"anchor_uncertainty_seconds"} if "anchor" in evidence else set()))
                _safe_message(finding["detail"], "preservation.detail")
                _safe_text(finding["device"], "preservation.device")
                if finding["peer"] is not None:
                    if finding["category"] is None:
                        _key_for_cell(finding["peer"], Cell.from_dict({
                            name: finding[name] for name in _finding_dimensions(finding)}), "preservation.peer")
                    else:
                        _subject_key(categories.get(finding["category"]), finding["peer"], "preservation.peer")
        except (KeyError, TypeError, ValueError) as error:
            raise ArtifactError(str(error)) from error
    try:
        verdict.validate_scope(getattr(decision, "scope", None), summary, report, status)
        coverage_record.validate(decision.coverage)
        if decision.scope["unclaimed"] != coverage_record.unclaimed(decision.coverage):
            raise ValueError("scope differs from sealed coverage")
    except (KeyError, TypeError, ValueError) as error:
        raise ArtifactError(str(error)) from error
    _safe_message(summary, "decision.summary")
    if codes and not summary.startswith(codes[0] + ":"):
        raise ArtifactError("decision summary is not a valid one line summary")
    findings = getattr(decision, "findings", None)
    if not isinstance(findings, list):
        raise ArtifactError("decision findings must be a list")
    for index, finding in enumerate(findings):
        label = f"decision.findings[{index}]"
        _safe_text(
            getattr(finding, "obligation_id", None),
            f"{label}.obligation_id",
            pattern=_OBLIGATION_ID,
        )
        _safe_text(getattr(finding, "device", None), f"{label}.device")
        if (getattr(finding, "evidence_basis", None), getattr(finding, "evidence_scope", None)) not in {
            ("none", "none"), ("point", "point"), ("samples", "points"), ("age_witness", "interval"), ("record_age", "interval"),
        }:
            raise ArtifactError(f"{label} has an invalid evidence basis or scope")
        finding_status = getattr(finding, "status", None)
        finding_code = getattr(finding, "code", None)
        finding_detail = getattr(finding, "detail", None)
        if finding_status not in {"met", "failed"}:
            raise ArtifactError(f"{label}.status is invalid")
        if finding_code is not None and finding_code not in CODE_PRECEDENCE:
            raise ArtifactError(f"{label}.code is invalid")
        _safe_message(finding_detail, f"{label}.detail", allow_empty=True)
        if finding_status == "met" and finding_code is not None:
            raise ArtifactError(f"{label} carries failure data for a met obligation")
        if finding_status == "failed" and (finding_code is None or not finding_detail):
            raise ArtifactError(f"{label} has no complete failure")
    problems = getattr(decision, "problems", None)
    if not isinstance(problems, list):
        raise ArtifactError("decision problems must be a list")
    for index, problem in enumerate(problems):
        label = f"decision.problems[{index}]"
        if not isinstance(problem, tuple) or len(problem) != 2:
            raise ArtifactError(f"{label} must be a code and detail pair")
        code, detail = problem
        if code not in CODE_PRECEDENCE:
            raise ArtifactError(f"{label}.code is invalid")
        _safe_message(detail, f"{label}.detail")


def _payload(
    run_id: str,
    decision: Any,
    body: Mapping[str, Any],
    runtime: Mapping[str, Any],
) -> dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "run_id": run_id,
        "runtime": dict(runtime),
        "result": {
            "status": decision.status,
            "summary": decision.summary,
            "scope": decision.scope,
            "failure_codes": list(decision.codes),
        },
        "coverage": decision.coverage,
        "findings": [finding.to_dict() for finding in decision.findings],
        "problems": [
            {"code": code, "detail": detail} for code, detail in decision.problems
        ],
        **({"preservation": decision.preservation} if decision.preservation is not None else {}),
        **dict(body),
    }


def _read_written_bytes(path: Path) -> bytes:
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(descriptor, "rb") as handle:
            return handle.read()
    except OSError as error:
        raise ArtifactError(f"cannot read back {path}: {error}") from error


def _reject_json_constant(value: str) -> None:
    raise ValueError(f"{value} is not valid JSON")


def _validate_written(path: Path, contents: bytes, intended: dict[str, Any]) -> None:
    try:
        parsed = json.loads(
            contents.decode("utf-8"),
            parse_constant=_reject_json_constant,
        )
    except (UnicodeDecodeError, ValueError) as error:
        raise ArtifactError(f"{path} is not valid UTF-8 JSON after writing: {error}") from error
    if parsed != intended:
        raise ArtifactError(f"{path} does not match the intended evidence")


@_artifact_boundary
def write(
    directory: Path | str,
    run_id: str,
    decision: Any,
    body: dict[str, Any],
    runtime: dict[str, Any],
    *,
    capture: Any = None,
) -> WrittenArtifact:
    """Validate and exclusively write one normalized evidence file.

    The file holds the decision as given. The returned reading says what a reader may
    show of it, with the capture receipt when decide passes one, which must have been
    issued for this run (see `read`).
    """
    _safe_text(run_id, "run_id", pattern=_RUN_ID)
    vendors, shown = read(decision, body, capture=capture, run_id=run_id)
    _validate_runtime(runtime)
    intended = _payload(run_id, decision, body, runtime)
    try:
        contents = json.dumps(
            intended,
            allow_nan=False,
            sort_keys=True,
            indent=2,
        ).encode("utf-8")
    except (TypeError, ValueError) as error:
        raise ArtifactError(f"evidence is not valid JSON: {error}") from error

    target_dir = Path(directory)
    try:
        target_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    except OSError as error:
        raise ArtifactError(f"cannot create {target_dir}: {error}") from error
    path = target_dir / f"converg-{run_id}.json"
    descriptor: int | None = None
    try:
        descriptor = os.open(
            path,
            os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW,
            0o600,
        )
        os.fchmod(descriptor, 0o600)
        with os.fdopen(descriptor, "wb") as handle:
            descriptor = None
            handle.write(contents)
            handle.flush()
            os.fsync(handle.fileno())
    except OSError as error:
        if descriptor is not None:
            os.close(descriptor)
        raise ArtifactError(
            f"cannot create {path}. converg never overwrites evidence: {error}"
        ) from error

    written = _read_written_bytes(path)
    _validate_written(path, written, intended)
    return WrittenArtifact(
        path=path,
        digest=hashlib.sha256(written).hexdigest(),
        vendors=vendors,
        reading=shown,
    )


def _validate_counts(counts: Any) -> dict[str, int]:
    values = _mapping(counts, "counts", _COUNT_FIELDS)
    return {
        field_name: _integer(values[field_name], f"counts.{field_name}")
        for field_name in sorted(_COUNT_FIELDS)
    }


def _public_fields(decision: Any, vendors: tuple[str, ...]) -> dict[str, Any]:
    """Project a decision and the vendors derived from its validated body."""
    devices = sorted({finding.device for finding in decision.findings}
                     | coverage_record.devices(coverage_record.unclaimed(decision.coverage)))
    return {
        "schema_version": SCHEMA_VERSION,
        "status": decision.status,
        "summary": decision.summary,
        "scope": decision.scope,
        "failure_codes": list(decision.codes),
        **({"proof_details": [{"obligation_id": f.obligation_id, "detail": f.detail}
                              for f in decision.findings if f.status == "met" and f.detail]}
           if any(f.status == "met" and f.detail for f in decision.findings) else {}),
        **({"preservation": decision.preservation} if decision.preservation is not None else {}),
        "affected_devices": devices,
        "vendors": list(vendors),
    }


@_artifact_boundary
def recomputed_result(decision: Any, body: dict[str, Any], *, capture: Any = None) -> dict[str, Any]:
    """Validate replay inputs and project the same public fields without writing evidence.

    With the sealed capture (enforce), the projection is the stored verdict's. Without it,
    the result also carries the offline `reading`, which says which labels converg can
    vouch for (see `planning.reading`). When the body's obligations differ from the ones its
    intents derive, the projection is a FAIL with INTEGRITY_FAILED, whatever the decision says.
    """
    decision, vendors, shown = _checked(decision, body, capture, None, recompute=True)
    public = _public_fields(decision, vendors)
    if capture is None:
        public["reading"] = shown
    return public


@_artifact_boundary
def public_result(
    run_id: str,
    decision: Any,
    written: WrittenArtifact,
    counts: dict[str, int],
) -> dict[str, Any]:
    """Return the complete, stable public projection of a written artifact."""
    _safe_text(run_id, "run_id", pattern=_RUN_ID)
    _validate_decision(decision)
    if written.path.name != f"converg-{run_id}.json":
        raise ArtifactError("written artifact filename does not match the run identity")
    _safe_text(written.digest, "written artifact digest", pattern=_SHA256)
    if (
        tuple(sorted(set(written.vendors))) != written.vendors
        or any(vendor not in packs.names() for vendor in written.vendors)
    ):
        raise ArtifactError("written artifact vendors are invalid")
    projected = _public_fields(decision, written.vendors)
    return {
        "schema_version": projected.pop("schema_version"),
        "run_id": run_id,
        "status": projected.pop("status"),
        "summary": projected.pop("summary"),
        "scope": projected.pop("scope"),
        "failure_codes": projected.pop("failure_codes"),
        "counts": _validate_counts(counts),
        **projected,
        "artifact": {
            "filename": written.path.name,
            "body_sha256": written.digest,
        },
    }


def _validate_baseline_replay(decision, body):
    """Recompute baseline findings from retained documents, never their summary fields."""
    report = getattr(decision, "preservation", None)
    used = report and any("baseline" in item["evidence"] for item in report["findings"])
    if not body.get("baseline") and not used:
        return
    from ansible_collections.converg.verify.plugins.plugin_utils.facts import FactIndex
    from ansible_collections.converg.verify.plugins.plugin_utils.planning import SamplingPolicy
    from ansible_collections.converg.verify.plugins.plugin_utils.records import (
        Obligation,
        Observation,
        ReadInstance,
    )

    try:
        obligations = [Obligation(**item) for item in body["obligations"]]
        index = FactIndex([ReadInstance.from_dict(item) for item in body["reads"]],
                          [Observation(**item) for item in body["observations"]], obligations,
                          baseline=[([ReadInstance.from_dict(item) for item in document["reads"]],
                                     [Observation(**item) for item in document["observations"]])
                                    for document in body.get("baseline", [])])
        policy = SamplingPolicy()
        if report is None:
            raise ValueError("baseline evidence has no preservation report")
        retained = next((item["evidence"] for item in report["findings"]
                         if item["evidence"]["clock_skew_bound_seconds"] is not None), None)
        if retained:
            policy = SamplingPolicy(clock_skew_bound_seconds=retained["clock_skew_bound_seconds"],
                                    clock_drift_bound_ppm=retained["clock_drift_bound_ppm"])
        devices = sorted({item["device"] for item in body["reads"]})
        recomputed = preservation.evaluate(report["context"], devices, index, obligations, policy)
        if recomputed != report:
            raise ValueError("baseline findings differ from the retained documents")
    except (ValueError, TypeError, KeyError, AttributeError) as error:
        raise ArtifactError(f"INTEGRITY_FAILED: baseline replay: {error}") from error
