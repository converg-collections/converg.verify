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
from ansible_collections.converg.verify.plugins.plugin_utils.records import SCHEMA_VERSION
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


def _mapping(
    value: Any,
    label: str,
    fields: frozenset[str],
    *,
    allow_subset: bool = False,
) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise ArtifactError(f"{label} must be an object")
    actual = set(value)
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


def _validate_obligation(value: Any, index: int, reads: set[tuple[str, str]]) -> None:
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
    from ansible_collections.converg.verify.plugins.plugin_utils.records import Obligation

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
    document = _mapping(body, "body", _BODY_FIELDS | ({"baseline"} if isinstance(body, Mapping) and "baseline" in body else set()))
    _integer(document["required_samples"], "body.required_samples", minimum=1)
    for index, item in enumerate(_list(document["intent"], "body.intent")):
        _validate_intent(item, index)
    reads = {_validate_read(item, index): bindings.read_for(
        item["platform"], item["read_id"], Cell.from_dict(item["cell"]))
        for index, item in enumerate(_list(document["reads"], "body.reads"))}
    for index, item in enumerate(_list(document["obligations"], "body.obligations")):
        _validate_obligation(item, index, reads)
    from ansible_collections.converg.verify.plugins.plugin_utils.records import (
        Obligation,
        ReadInstance,
    )

    # Preserve structural diagnostics before checking the platform proof contract.
    # Malformed identities and semantic omissions share the public ArtifactError boundary.
    try:
        instances = tuple(ReadInstance.from_dict(item) for item in document["reads"])
        platforms = bindings.validate_platform_consistency(document["intent"], instances)
        for item in document["obligations"]:
            obligation = Obligation(**dict(item))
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
            preservation.validate_result(report, status, codes)
            for device, peers in report["context"]["excluded"].items():
                _safe_text(device, "preservation.excluded.device")
                for peer in peers:
                    if not any(category.key_domain(peer) for category, _cell in preservation._scope_domains(report)):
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
) -> WrittenArtifact:
    """Validate and exclusively write one normalized evidence file."""
    _safe_text(run_id, "run_id", pattern=_RUN_ID)
    _validate_decision(decision)
    vendors = _validate_body(body)
    difference = _sealed_difference(body)
    if difference is not None and "INTEGRITY_FAILED" not in decision.codes:
        raise ArtifactError(f"the decision does not report that {difference}")
    _validate_baseline_replay(decision, body)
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
def recomputed_result(decision: Any, body: dict[str, Any]) -> dict[str, Any]:
    """Validate replay inputs and project the same public fields without writing evidence.

    When the body's obligations differ from the ones its intents derive, the projection is a
    FAIL with INTEGRITY_FAILED, whatever the decision says.
    """
    _validate_decision(decision)
    vendors = _validate_body(body)
    difference = _sealed_difference(body)
    if difference is not None:
        decision = _integrity_failure(decision, difference)
    _validate_baseline_replay(decision, body)
    return _public_fields(decision, vendors)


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
