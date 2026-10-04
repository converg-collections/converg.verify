# SPDX-License-Identifier: GPL-3.0-or-later
"""Write normalized evidence and project the small public result.

The file is created exclusively and never replaced. Its SHA-256 digest lets a
consumer prove that the file bytes have not changed since the digest was
recorded. The digest is not a signature and does not prove who produced the
file.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ansible_collections.converg.verify.plugins.plugin_utils import (
    bindings,
    engine,
    packs,
    preservation,
    verdict,
)
from ansible_collections.converg.verify.plugins.plugin_utils import coverage as coverage_record
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import readable_cells
from ansible_collections.converg.verify.plugins.plugin_utils.contract import Cell
from ansible_collections.converg.verify.plugins.plugin_utils.evidence_text import (
    UNSAFE_MESSAGE as _UNSAFE_MESSAGE,
)
from ansible_collections.converg.verify.plugins.plugin_utils.records import SCHEMA_VERSION
from ansible_collections.converg.verify.plugins.plugin_utils.timing import (
    finite_nonnegative,
    valid_read_timing,
)
from ansible_collections.converg.verify.plugins.plugin_utils.verdict import CODE_PRECEDENCE

_BODY_FIELDS = frozenset({"intent", "obligations", "observations", "reads"})
_READ_FIELDS = frozenset({"read", "device", "platform", "read_id", "cell", "parameters", "command"})
_INTENT_FIELDS = frozenset(
    {
        "device",
        "peer",
        "local_as",
        "remote_as",
        "present",
        "enabled",
        "ipv4_unicast",
        "sources",
    }
)
_OBLIGATION_FIELDS = frozenset(
    {
        "obligation_id",
        "device",
        "kind",
        "peer",
        "expected",
        "required_samples",
        "reads",
    }
)
_OBSERVATION_FIELDS = frozenset({
    "read", "device", "pack", "pack_version", "rounds", "error",
})
_ACQUISITION_FIELDS = frozenset({"round", "value", "timing"})
_AGE_FIELDS = frozenset({
    "seconds", "semantics", "granularity_seconds", "certified", "basis", "transition_epoch",
})
_SUMMARY_FIELDS = frozenset({"local_as", "neighbors"})
_NEIGHBOR_FIELDS = frozenset({"state", "remote_as", "prefixes"})
_RUNTIME_FIELDS = frozenset({"ansible_core", "collection"})
_COUNT_FIELDS = frozenset({"tasks", "obligations", "observations"})
_EXPECTED_FIELDS = frozenset({"local_as", "remote_as"})
_OBLIGATION_KINDS = frozenset(
    {
        "bgp.process.present",
        "bgp.neighbor.configured",
        "bgp.neighbor.absent",
        "bgp.neighbor.ipv4_unicast_active",
        "bgp.session.established",
        "bgp.session.not_established",
        "bgp.session.admin_down",
    }
)
_SAFE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}")
_RUN_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
_OBLIGATION_ID = re.compile(r"[0-9a-f]{16}")
_VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+")
_SHA256 = re.compile(r"[0-9a-f]{64}")


class ArtifactError(Exception):
    """The evidence file could not be validated or written safely."""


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
            f"{label} has invalid fields: expected {sorted(fields)!r}, got {sorted(actual)!r}"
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


def _optional_bool(value: Any, label: str) -> None:
    if value is not None and not isinstance(value, bool):
        raise ArtifactError(f"{label} must be true, false, or null")


def _integer(value: Any, label: str, *, minimum: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise ArtifactError(f"{label} must be an integer of at least {minimum}")
    return value


def _as_number(value: Any, label: str, *, optional: bool = False) -> None:
    if optional and value is None:
        return
    number = _integer(value, label, minimum=1)
    if number > 4_294_967_295:
        raise ArtifactError(f"{label} exceeds the BGP autonomous system number range")


def _ipv4(value: Any, label: str, *, allow_empty: bool = False) -> str:
    if allow_empty and value == "":
        return ""
    if not isinstance(value, str):
        raise ArtifactError(f"{label} must be an IPv4 address")
    try:
        parsed = ipaddress.ip_address(value)
    except ValueError as error:
        raise ArtifactError(f"{label} must be an IPv4 address") from error
    if parsed.version != 4 or str(parsed) != value:
        raise ArtifactError(f"{label} must be a canonical IPv4 address")
    return value


def _validate_intent(value: Any, index: int) -> None:
    label = f"body.intent[{index}]"
    if isinstance(value, Mapping) and "category" in value:
        from ansible_collections.converg.verify.plugins.plugin_utils.categories import get
        from ansible_collections.converg.verify.plugins.plugin_utils.contract import (
            STATE_SEMANTICS,
            SubjectKey,
        )

        # merged is implicit; any other stored state must be one the contract executes.
        item = _mapping(value, label, frozenset({
            "category", "subject", "platform", "assertions", "sources"})
            | ({"state"} if "state" in value else frozenset()))
        if "state" in item and (item["state"] == "merged" or not isinstance(item["state"], str)
                                or not getattr(STATE_SEMANTICS.get(item["state"]), "admitted_kinds", ())):
            raise ArtifactError(f"{label}.state is not an admitted resource state")
        category = get(item["category"])
        subject = _mapping(item["subject"], label + ".subject", frozenset({"device", "cell", "key"}))
        _safe_text(subject["device"], label + ".device")
        _ipv4(subject["key"], label + ".key")
        key = SubjectKey.from_dict(subject)
        bindings.require_cell(item["category"], item["platform"], key.cell)
        seen = set()
        for assertion in _list(item["assertions"], label + ".assertions"):
            _mapping(assertion, label + ".assertion", frozenset({"attribute", "value", "polarity"}))
            spec = category.attribute(assertion["attribute"])
            engine.admission(category, bindings.get(item["category"], item["platform"]),
                             spec.name, platform=item["platform"])
            if (spec.name in seen or assertion["polarity"] not in {"asserted", "default"}
                    or not spec.domain(assertion["value"])):
                raise ArtifactError("invalid admitted assertion")
            seen.add(spec.name)
        for source in _list(item["sources"], label + ".sources"):
            _integer(source, label + ".source", minimum=1)
        return
    item = _mapping(value, label, _INTENT_FIELDS | ({"cell"} if "cell" in value else set()))
    if "cell" in item and Cell.from_dict(item["cell"]) not in readable_cells():
        raise ArtifactError("unsupported intent cell")
    _safe_text(item["device"], f"{label}.device")
    _ipv4(item["peer"], f"{label}.peer")
    _as_number(item["local_as"], f"{label}.local_as", optional=True)
    _as_number(item["remote_as"], f"{label}.remote_as", optional=True)
    _optional_bool(item["present"], f"{label}.present")
    _optional_bool(item["enabled"], f"{label}.enabled")
    if not isinstance(item["ipv4_unicast"], bool):
        raise ArtifactError(f"{label}.ipv4_unicast must be true or false")
    for source_index, source in enumerate(_list(item["sources"], f"{label}.sources")):
        _integer(source, f"{label}.sources[{source_index}]", minimum=1)


def _validate_expected(value: Any, label: str) -> None:
    expected = _mapping(value, label, _EXPECTED_FIELDS, allow_subset=True)
    for field_name, field_value in expected.items():
        _as_number(field_value, f"{label}.{field_name}")


def _validate_read(value: Any, index: int) -> tuple[str, str]:
    label = f"body.reads[{index}]"
    item = _mapping(value, label, _READ_FIELDS)
    identity = _safe_text(item["read"], f"{label}.read", pattern=_OBLIGATION_ID)
    device = _safe_text(item["device"], f"{label}.device")
    if item["platform"] not in packs.names():
        raise ArtifactError(f"{label}.platform is not supported")
    _safe_text(item["read_id"], f"{label}.read_id")
    cell = item["cell"]
    if not isinstance(cell, Mapping) or Cell.from_dict(cell) not in readable_cells():
        raise ArtifactError(f"{label}.cell is not readable")
    parameters = item["parameters"]
    if not isinstance(parameters, Mapping):
        raise ArtifactError(f"{label}.parameters must be an object")
    for key, parameter in parameters.items():
        _safe_text(key, f"{label}.parameters key")
        _safe_message(parameter, f"{label}.parameters value")
    _safe_message(item["command"], f"{label}.command")
    return device, identity


def _validate_obligation(value: Any, index: int, reads: set[tuple[str, str]]) -> None:
    label = f"body.obligations[{index}]"
    extra = {"cell", "category", "rows"} & set(value)
    item = _mapping(value, label, _OBLIGATION_FIELDS | extra)
    if extra:
        from ansible_collections.converg.verify.plugins.plugin_utils.categories import get
        from ansible_collections.converg.verify.plugins.plugin_utils.records import Obligation

        try:
            obligation = Obligation(**dict(item))
            category = get(obligation.category)
            if not any(obligation.cell == read.cell
                       for binding in bindings.for_category(category.name) for read in binding.reads):
                raise ValueError("unsupported obligation cell")
            if obligation.rows and obligation.rows != category.rows(obligation):
                raise ValueError("altered obligation rows")
        except (ValueError, TypeError, KeyError) as error:
            raise ArtifactError(str(error)) from error
    _safe_text(item["obligation_id"], f"{label}.obligation_id", pattern=_OBLIGATION_ID)
    _safe_text(item["device"], f"{label}.device")
    if item["kind"] not in _OBLIGATION_KINDS:
        raise ArtifactError(f"{label}.kind is not a supported obligation")
    for read in _list(item["reads"], f"{label}.reads"):
        _safe_text(read, f"{label}.reads id", pattern=_OBLIGATION_ID)
        if (item["device"], read) not in reads:
            raise ArtifactError(f"{label} read is not listed for its device")
    _ipv4(item["peer"], f"{label}.peer", allow_empty=True)
    _validate_expected(item["expected"], f"{label}.expected")
    required = item["required_samples"]
    if required is not None:
        _integer(required, f"{label}.required_samples", minimum=1)


def _validate_neighbor(value: Any, label: str) -> None:
    neighbor = _mapping(value, label, _NEIGHBOR_FIELDS | {"age"}, allow_subset=True)
    if not _NEIGHBOR_FIELDS <= set(neighbor):
        raise ArtifactError(f"{label} is missing neighbor fields")
    if "age" in neighbor:
        age = _mapping(neighbor["age"], f"{label}.age", _AGE_FIELDS)
        if age["semantics"] not in {
            "established_duration", "since_last_established", "never_established", "unknown",
        } or age["basis"] not in {"ios_duration", "eos_epoch_without_clock"}:
            raise ArtifactError(f"{label}.age has invalid semantics or basis")
        if not isinstance(age["certified"], bool):
            raise ArtifactError(f"{label}.age.certified must be boolean")
        for name in ("seconds", "granularity_seconds", "transition_epoch"):
            if age[name] is not None and not finite_nonnegative(age[name]):
                raise ArtifactError(f"{label}.age.{name} must be finite and nonnegative")
    if neighbor["state"] not in {"Established", "Idle", "Idle (Admin)"}:
        raise ArtifactError(f"{label}.state is not normalized")
    _as_number(neighbor["remote_as"], f"{label}.remote_as")
    prefixes = neighbor["prefixes"]
    if neighbor["state"] == "Established":
        _integer(prefixes, f"{label}.prefixes")
    elif prefixes is not None:
        raise ArtifactError(f"{label}.prefixes must be null when the state is Idle")


def _validate_summary(value: Any, label: str) -> None:
    summary = _mapping(value, label, _SUMMARY_FIELDS)
    _as_number(summary["local_as"], f"{label}.local_as", optional=True)
    neighbors = summary["neighbors"]
    if not isinstance(neighbors, Mapping):
        raise ArtifactError(f"{label}.neighbors must be an object")
    for peer, neighbor in neighbors.items():
        _ipv4(peer, f"{label}.neighbors key")
        _validate_neighbor(neighbor, f"{label}.neighbors[{peer!r}]")


def _validate_observation(value: Any, index: int, reads: set[tuple[str, str]]) -> str:
    label = f"body.observations[{index}]"
    item = _mapping(value, label, _OBSERVATION_FIELDS)
    _safe_text(item["read"], f"{label}.read", pattern=_OBLIGATION_ID)
    _safe_text(item["device"], f"{label}.device")
    if (item["device"], item["read"]) not in reads:
        raise ArtifactError(f"{label} read is not listed for its device")
    pack = item["pack"]
    try:
        declaration = packs.for_pack(pack)
    except ValueError as error:
        raise ArtifactError(f"{label}.pack is not a supported normalized pack") from error
    _safe_text(item["pack_version"], f"{label}.pack_version", pattern=_VERSION)
    for number, captured in enumerate(_list(item["rounds"], f"{label}.rounds")):
        location = f"{label}.rounds[{number}]"
        acquisition = _mapping(captured, location, _ACQUISITION_FIELDS)
        _integer(acquisition["round"], f"{location}.round")
        if not valid_read_timing(acquisition["timing"]):
            raise ArtifactError(f"{location}.timing is invalid")
        _validate_summary(acquisition["value"], f"{location}.value")
    if item["error"] is not None:
        _safe_message(item["error"], f"{label}.error")
    return declaration.platform


def _validate_body(body: Any) -> tuple[str, ...]:
    document = _mapping(body, "body", _BODY_FIELDS)
    for index, item in enumerate(_list(document["intent"], "body.intent")):
        _validate_intent(item, index)
    reads = {_validate_read(item, index)
             for index, item in enumerate(_list(document["reads"], "body.reads"))}
    for index, item in enumerate(_list(document["obligations"], "body.obligations")):
        _validate_obligation(item, index, reads)
    vendors = {
        _validate_observation(item, index, reads)
        for index, item in enumerate(_list(document["observations"], "body.observations"))
    }
    return tuple(sorted(vendors))


def _validate_runtime(runtime: Any) -> None:
    values = _mapping(runtime, "runtime", _RUNTIME_FIELDS, allow_subset=True)
    for field_name, value in values.items():
        _safe_message(value, f"runtime.{field_name}")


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
                    _ipv4(peer, "preservation.excluded.peer")
            for cell in report["cells"]:
                _mapping(cell, "preservation.cell", frozenset({
                    "device", "vrf", "afi", "safi", "population",
                }))
                _safe_text(cell["device"], "preservation.cell.device")
                # Look only at declared dimension names. Reading "everything else"
                # would make this check reject junk keys too, which is the field
                # check's job and would leave that property unproven.
                names = {key for declared in readable_cells()
                         for key, _value in declared.dimensions}
                dimensions = {key: value for key, value in cell.items() if key in names}
                if Cell.from_dict(dimensions) not in readable_cells():
                    raise ArtifactError("preservation cell is outside the supported read scope")
            for hole in report["open"]:
                _mapping(hole, "preservation.open", frozenset({
                    "reason", "detail", "closing_evidence",
                }))
                _safe_message(hole["detail"], "preservation.open.detail")
                _safe_message(hole["closing_evidence"], "preservation.open.closing_evidence")
            for finding in report["findings"]:
                _mapping(finding, "preservation.finding", frozenset({
                    "claim_class", "category", "device", "peer", "vrf", "afi", "safi", "status",
                    "detail", "healthy_at_start", "claim", "evidence", "in_scope", "exclusion_reason",
                }))
                evidence = _mapping(finding["evidence"], "preservation.evidence", frozenset({
                    "started_monotonic", "read_timing", "age", "state", "age_bounds_seconds",
                    "window_bounds_seconds", "clock_skew_bound_seconds",
                }))
                if evidence["age"] is not None:
                    _mapping(evidence["age"], "preservation.age", _AGE_FIELDS)
                _safe_message(finding["detail"], "preservation.detail")
                _safe_text(finding["device"], "preservation.device")
                if finding["peer"] is not None:
                    _ipv4(finding["peer"], "preservation.peer")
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


def recomputed_result(decision: Any, body: dict[str, Any]) -> dict[str, Any]:
    """Validate replay inputs and project the same public fields without writing evidence."""
    _validate_decision(decision)
    return _public_fields(decision, _validate_body(body))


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
