# SPDX-License-Identifier: GPL-3.0-or-later
"""Decide PASS or FAIL from obligations and normalized observations.

PASS requires one trustworthy, successful observation for every obligation.
Any missing coverage, ambiguous record, unmet state, or internal evaluator error
fails closed.
"""

from __future__ import annotations

from collections.abc import Mapping
from copy import deepcopy
from dataclasses import dataclass, field, replace

from ansible_collections.converg.verify.plugins.plugin_utils import coverage as coverage_record
from ansible_collections.converg.verify.plugins.plugin_utils import engine
from ansible_collections.converg.verify.plugins.plugin_utils.categories import (
    get,
)
from ansible_collections.converg.verify.plugins.plugin_utils.contract import (
    UNREADABLE_REASONS,
    Cell,
    Derived,
    Polarity,
    Role,
    RowStatus,
    SetRow,
    joint,
    values_equal,
)
from ansible_collections.converg.verify.plugins.plugin_utils.evidence_text import (
    counted,
    observed_value,
    sanitize_message,
)
from ansible_collections.converg.verify.plugins.plugin_utils.facts import CellFacts, FactIndex
from ansible_collections.converg.verify.plugins.plugin_utils.planning import SamplingPolicy
from ansible_collections.converg.verify.plugins.plugin_utils.records import (
    DEADLINE_EXPIRED,
    HORIZON_EXPIRED,
    Finding,
    Obligation,
)

PASS = "PASS"
FAIL = "FAIL"

CODE_PRECEDENCE = (
    "INTEGRITY_FAILED",
    "CAPTURE_MISSING",
    "AUTOMATION_FAILED",
    "CHECK_MODE_ONLY",
    "NO_VERIFIABLE_INTENT",
    "INTENT_CONFLICT",
    "PLATFORM_UNSUPPORTED",
    "OBSERVATION_FAILED",
    "EVIDENCE_UNAVAILABLE",
    "STATE_MISMATCH",
    "CONVERGENCE_TIMEOUT",
    "PRESERVATION_REFUTED",
)
KNOWN_CODES = frozenset(CODE_PRECEDENCE)
# The line limit and the budget for a cause that cannot fit beside even the smallest scope.
SUMMARY_LIMIT = 1024
SUMMARY_HEAD_LIMIT = 256
SUMMARY_CUT_MARKER = " ... (the full text is in the evidence file)"
# The most unclaimed entries the summary names; the evidence scope lists them all.
UNCLAIMED_NAMED = 5


@dataclass(frozen=True)
class Verdict:
    status: str
    summary: str
    codes: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    problems: list[tuple[str, str]] = field(default_factory=list)
    preservation: dict | None = None

    coverage: list[dict] = field(default_factory=list)
    domains: list[dict] = field(default_factory=list)
    unchecked: tuple[str, ...] = ()
    scope: dict = field(init=False)

    def __post_init__(self):
        from ansible_collections.converg.verify.plugins.plugin_utils import preservation

        coverage_record.validate(self.coverage)
        try:
            domains = deepcopy(self.domains)
            domain = render_domains(domains)
        except Exception:  # noqa: BLE001
            # A broken category description must not break the fallback verdict.
            domains = []
            domain = render_domains(domains)
        if self.findings and not domains:
            detail = "verdict has no intent domain"
            object.__setattr__(self, "status", FAIL)
            object.__setattr__(self, "codes", _ordered(set(self.codes) | {"INTEGRITY_FAILED"}))
            object.__setattr__(self, "problems", [*self.problems, ("INTEGRITY_FAILED", detail)])
            object.__setattr__(self, "summary", f"INTEGRITY_FAILED: {detail}")
        object.__setattr__(self, "domains", domains)
        scope = {
            "intent": {
                **({"unchecked": list(self.unchecked)} if self.unchecked else {}),
                "domain": domain,
                "domains": deepcopy(domains),
                "devices": sorted({f.device for f in self.findings}
                                  | coverage_record.devices(coverage_record.unclaimed(self.coverage))),
                "obligations": [f.obligation_id for f in self.findings],
                "proven": [f.obligation_id for f in self.findings if f.status == "met"],
                "evidence_scopes": sorted({f.evidence_scope for f in self.findings
                                           if f.status == "met"}),
            },
            "preservation": preservation.summary_scope(self.preservation),
            "unclaimed": coverage_record.unclaimed(self.coverage),
        }
        object.__setattr__(self, "scope", scope)
        base = self.summary.split("; scope: ", 1)[0]
        object.__setattr__(self, "summary", bounded_summary(base, scope, self.preservation))


def unproven(decision: Verdict, detail: str) -> Verdict:
    """Return the decision with no finding counted as proven, for obligations that differ from their intents.

    Each finding fails with INTEGRITY_FAILED and this detail, with no evidence, and every
    domain shows none proven. A finding that already fails with INTEGRITY_FAILED keeps its own,
    more specific detail. Status, codes and problems are the caller's to set.
    """
    findings = [item if (item.status, item.code) == ("failed", "INTEGRITY_FAILED") else
                replace(item, status="failed", code="INTEGRITY_FAILED", detail=detail,
                        evidence_basis="none", evidence_scope="none") for item in decision.findings]
    return replace(decision, findings=findings, domains=[{**domain, "proven": 0} for domain in decision.domains])


def _domain_group(groups, category, cell, kind):
    """Use the same grouping for observed results and the independently sealed plan."""
    declaration = get(category)
    specific = any(item.scope_label for item in declaration.kinds)
    key = (category, tuple(sorted(cell.items())), kind if specific else "")
    if key not in groups:
        domain = {"category": category, "cell": dict(cell), "obligations": 0}
        if specific:
            declaration.kind(kind)
            domain["kind"] = kind
        groups[key] = domain
    groups[key]["obligations"] += 1
    return groups[key]


def _covered_domains(obligations: list[Obligation], findings: list[Finding]) -> list[dict]:
    groups = {}
    try:
        # Pair by identifier, never by position: a domain must not inherit another
        # domain's proof because two lists happened to be ordered differently.
        status = {finding.obligation_id: finding.status for finding in findings}
        identifiers = {item.obligation_id for item in obligations}
        if (len(status) != len(findings) or len(findings) != len(obligations)
                or len(identifiers) != len(obligations)):
            return []
        for item in obligations:
            if item.obligation_id not in status:
                return []
            domain = _domain_group(groups, item.category, item.cell.to_dict(), item.kind)
            domain["proven"] = domain.get("proven", 0) + (status[item.obligation_id] == "met")
        return [groups[key] for key in sorted(groups)]
    except (AttributeError, TypeError, ValueError):
        return []


def plan_domains(plan: object, *, proven: set | None = None) -> list[dict]:
    """Group a sealed plan's obligations into the cells it actually covers."""
    if not isinstance(plan, dict) or not isinstance(plan.get("obligations"), list):
        raise TypeError("sealed plan has no obligations")
    groups: dict = {}
    for item in plan["obligations"]:
        if (not isinstance(item, dict) or not isinstance(item.get("category"), str)
                or not isinstance(item.get("cell"), dict)):
            raise TypeError("sealed plan obligation has no category cell")
        group = _domain_group(groups, item["category"], item["cell"], item.get("kind"))
        if proven is not None:
            group["proven"] = group.get("proven", 0) + (item.get("obligation_id") in proven)
    return [groups[key] for key in sorted(groups)]


def plan_devices(plan: dict) -> set:
    """Name every device a sealed plan touched, whether claimed or only recorded."""
    devices = {item["device"] for item in plan["obligations"]
               if isinstance(item.get("device"), str)}
    devices.update(name for name in plan.get("devices", []) if isinstance(name, str))
    coverage = plan.get("coverage")
    if isinstance(coverage, list):
        devices.update(coverage_record.devices(coverage))
    return devices


def render_domains(domains: object) -> str:
    """Describe registered category cells with their own bounded proof counts."""
    return "; ".join(_domain_descriptions(domains)) or "0/0 proven, no domain"


def _domain_descriptions(domains: object) -> list[str]:
    if not isinstance(domains, list):
        raise TypeError("intent domains must be a list")
    keys, descriptions = [], []
    for domain in domains:
        if (not isinstance(domain, dict)
                or set(domain) - {"kind"} != {"category", "cell", "obligations", "proven"}
                or not isinstance(domain["category"], str)
                or not isinstance(domain["cell"], dict)
                or any(not isinstance(key, str) or not isinstance(value, str) or not value
                       for key, value in domain["cell"].items())
                or not isinstance(domain["obligations"], int)
                or isinstance(domain["obligations"], bool) or domain["obligations"] < 1
                or not isinstance(domain["proven"], int) or isinstance(domain["proven"], bool)
                or not 0 <= domain["proven"] <= domain["obligations"]):
            raise ValueError("invalid intent domain")
        category = get(domain["category"])
        cell = Cell.from_dict(domain["cell"])
        if set(domain["cell"]) != set(category.cells):
            raise ValueError("intent domain has invalid cell dimensions")
        if any(item.scope_label for item in category.kinds):
            label = category.kind(domain.get("kind")).scope_label
            if not label:
                raise ValueError("missing claim scope label")
        else:
            if "kind" in domain:
                raise ValueError("unexpected claim kind in intent domain")
            label = category.describe_domain(cell)
        keys.append((category.name, cell.dimensions, domain.get("kind", "")))
        descriptions.append(f"{domain['proven']}/{domain['obligations']} obligations proven for "
                            + label)
    if keys != sorted(set(keys)):
        raise ValueError("intent domains must be unique and sorted")
    return descriptions


def scope_text(scope: dict) -> str:
    return _scope_text(scope, scope["intent"]["domain"], scope["preservation"])


def _scope_text(scope: dict, domain: str, preserved: str, named: int = UNCLAIMED_NAMED) -> str:
    intent = scope["intent"]
    # Reserve space for limits from the full set of checks even when the
    # displayed list of domains must be shortened.
    kinds = [item["kind"] for item in intent["domains"] if "kind" in item]
    notices = {}
    for name in [*kinds, *intent.get("unchecked", [])]:
        notice = get(name.partition(".")[0]).kind(name).scope_notice
        if notice:
            notices[notice] = None
    labels = {"point": "read", "points": "sampled reads",
              "interval": "certified interval", "none": "none"}
    evidence = ", ".join(labels[item] for item in intent["evidence_scopes"]) or "none"
    if len(intent["domains"]) > 1:
        separator = "; on "
    else:
        separator = " on " if intent["domains"] else ", on "
    return (f"{domain}{separator}{counted(len(intent['devices']), 'device')} "
            f"(evidence: {evidence}); "
            + preserved
            + f"; {counted(sum(item['path'] is None for item in scope['unclaimed']), 'unclaimed task')}, "
            + f"{unclaimed_leaf_text(scope['unclaimed'])} on "
            + counted(len(coverage_record.devices(scope["unclaimed"])), "device")
            + ("; no reader for platform" if any(
                item["reason"] == "no_reader_for_platform" for item in scope["unclaimed"]) else "")
            + ("; no reader for cell" if any(
                item["reason"] == "no_reader_for_cell" for item in scope["unclaimed"]) else "")
            + ("; no certified enumeration" if any(
                item["reason"] == "no_certified_enumeration" for item in scope["unclaimed"]) else "")
            + unclaimed_names(scope["unclaimed"], named)
            + (". No check ran for the failed task" if intent.get("unchecked") else "")
            + (". " + " ".join(notices) if notices else ""))


def unclaimed_names(records: list[dict], named: int = UNCLAIMED_NAMED) -> str:
    """Name the first unclaimed entries from sealed coverage, and count the rest.

    Coverage holds no task names or leaf values, so none can reach the line. A part that
    is not safe evidence text, such as a leaf path naming a password, is left out of its
    entry; the evidence scope still lists it.
    """
    if not records:
        return ""
    shown = [_unclaimed_entry(item) for item in records[:named]]
    rest = len(records) - len(shown)
    if not shown:
        return "; the unclaimed entries are named in the evidence scope"
    text = "; unclaimed: " + ", ".join(shown)
    if rest:
        text += f", and {rest} more; the full list is in the evidence scope"
    return text


def _shown(value: object) -> bool:
    return isinstance(value, str) and bool(value) and sanitize_message(value) == value


def _unclaimed_entry(item: dict) -> str:
    action = item["action"]
    task = f"task {item['sequence']}"
    if coverage_record.spellable_action(action) and _shown(action):
        task += f" {action}"
    if _shown(item["device"]):
        task += f" on {item['device']}"
    if item["path"] is not None:
        task = (f"leaf {item['path']} of " if _shown(item["path"]) else "a leaf of ") + task
    entry = f"{task} ({item['reason']})"
    if sanitize_message(entry) != entry:
        return f"{'a leaf of ' if item['path'] is not None else ''}task {item['sequence']} ({item['reason']})"
    return entry


def bounded_summary(base: str, scope: dict, report: dict | None, *, evidence_notice: bool = True) -> str:
    """Join a verdict text and its scope within the evidence line limit.

    The verdict and `validate_scope` both call this, so the stored summary is always its own
    recomputation. The cause stays whole if possible. Whole preservation clauses give way
    first, then named unclaimed entries, then whole intent domains. Each omission is named.
    If the cause cannot fit even then, cut it at a word and point to the evidence file.
    """
    from ansible_collections.converg.verify.plugins.plugin_utils import preservation

    clauses = preservation.summary_clauses(report)
    if clauses.render() != scope["preservation"]:
        raise ValueError("scope differs from preservation evidence")
    descriptions = _domain_descriptions(scope["intent"]["domains"])

    def suffix(elided, dropped=0, named=UNCLAIMED_NAMED):
        domain = scope["intent"]["domain"]
        if dropped:
            domain = "; ".join([*descriptions[:len(descriptions) - dropped],
                                f"and {counted(dropped, 'more domain')} (see scope.intent.domains)"])
        text = "; scope: " + _scope_text(scope, domain, clauses.render(elided), named)
        if evidence_notice and (elided or dropped or named < len(scope["unclaimed"])):
            text += SUMMARY_CUT_MARKER
        return text

    steps = [(elided, 0, UNCLAIMED_NAMED) for elided in range(clauses.count + 1)]
    steps += [(clauses.count, 0, named) for named in range(UNCLAIMED_NAMED - 1, -1, -1)]
    steps += [(clauses.count, dropped, 0) for dropped in range(1, len(descriptions) + 1)]
    tails = [suffix(elided, dropped, named) for elided, dropped, named in steps]
    for text in tails:
        if len(base) + len(text) <= SUMMARY_LIMIT:
            return base + text
    for text in tails:
        budget = SUMMARY_LIMIT - len(text)
        if budget >= SUMMARY_HEAD_LIMIT + len(SUMMARY_CUT_MARKER):
            break
    head = _cut_summary_words(base, budget)
    # A long word can leave spare room. Choose the scope again from the actual head,
    # so checking stored evidence produces exactly the line that was written.
    return bounded_summary(head, scope, report, evidence_notice=evidence_notice)


def _cut_summary_words(base: str, budget: int) -> str:
    end = max(0, budget - len(SUMMARY_CUT_MARKER))
    while end and not base[end].isspace():
        end -= 1
    return base[:end].rstrip() + SUMMARY_CUT_MARKER


def unclaimed_leaf_text(records: list[dict]) -> str:
    count = sum(item["path"] is not None for item in records)
    return f"{count} unclaimed {'leaf' if count == 1 else 'leaves'}"


def validate_scope(scope: object, summary: object, report: dict | None, status: str,
                   plan: dict | None = None) -> None:
    """Require an explicit, summary-visible scope even without preservation."""
    if not isinstance(scope, dict) or set(scope) != {"intent", "preservation", "unclaimed"}:
        raise ValueError("missing or invalid verdict scope")
    coverage_record.validate(scope["unclaimed"])
    if any(item["disposition"] != "unclaimed" for item in scope["unclaimed"]):
        raise ValueError("unclaimed scope contains a claimed record")
    intent = scope["intent"]
    if (not isinstance(intent, dict) or set(intent) - {"unchecked"} != {
            "domain", "domains", "devices", "obligations", "proven", "evidence_scopes"}
            or any(not isinstance(intent[key], list) for key in
                   ("devices", "obligations", "proven", "evidence_scopes"))
            or not set(intent["proven"]) <= set(intent["obligations"])
            or len(set(intent["proven"])) != len(intent["proven"])
            or len(set(intent["obligations"])) != len(intent["obligations"])
            or not set(intent["evidence_scopes"]) <= {"none", "point", "points", "interval"}):
        raise ValueError("invalid intent scope")
    if "unchecked" in intent:
        names = intent["unchecked"]
        if (status != "FAIL" or not isinstance(names, list) or not names
                or not all(isinstance(name, str) for name in names) or sorted(set(names)) != names
                or any(not get(name.partition(".")[0]).kind(name).scope_notice for name in names)):
            raise ValueError("invalid unchecked claims")
    domain = render_domains(intent["domains"])
    if intent["domain"] != domain:
        raise ValueError("intent domain differs from its covered domains")
    if (sum(item["obligations"] for item in intent["domains"]) != len(intent["obligations"])
            or sum(item["proven"] for item in intent["domains"]) != len(intent["proven"])):
        raise ValueError("intent domain counts differ from its obligations")
    if bool(intent["domains"]) != bool(intent["obligations"]):
        raise ValueError("intent obligations must have a domain")
    if plan is not None:
        # Registry membership and matching totals cannot tell whether a declared cell
        # is the cell that was actually read. Only the sealed plan can.
        if intent.get("unchecked", []) != plan.get("unchecked", []):
            raise ValueError("unchecked claims differ from the sealed plan")
        planned = {item["obligation_id"] for item in plan["obligations"]
                   if isinstance(item.get("obligation_id"), str)}
        if not set(intent["obligations"]) <= planned:
            raise ValueError("intent names an obligation the sealed plan never carried")
        covered = plan_domains(plan, proven=set(intent["proven"]))
        if intent["domains"] != covered:
            raise ValueError("intent domains differ from the sealed plan or proof counts")
        if not set(intent["devices"]) <= plan_devices(plan):
            raise ValueError("intent names a device the sealed plan never touched")
    if status == "PASS" and (not intent["obligations"]
                             or intent["proven"] != intent["obligations"]):
        raise ValueError("every intent obligation must be proven")
    if not isinstance(summary, str) or not _summary_matches(summary, scope, report):
        raise ValueError("summary must display the verdict scope")


def _summary_matches(summary: str, scope: dict, report: dict | None) -> bool:
    base = summary.split("; scope: ", 1)[0]
    if summary == bounded_summary(base, scope, report):
        return True
    # Older evidence named omitted scope clauses without the evidence-file notice.
    # Check its complete scope rendering too; never accept a missing or edited scope.
    return (SUMMARY_CUT_MARKER not in summary
            and summary == bounded_summary(base, scope, report, evidence_notice=False))


def decide(
    obligations: list[Obligation],
    index: FactIndex,
    problems: list[tuple[str, str]],
    coverage: list[dict] | None = None,
    *,
    policy: SamplingPolicy,
) -> Verdict:
    """Return a fail-closed verdict without leaking evaluator exceptions."""
    sealed = deepcopy([] if coverage is None else coverage)
    try:
        coverage_record.validate(sealed)
        decision = _decide(list(obligations), index, problems, deepcopy(sealed), policy=policy)
        coverage_record.validate_decision(decision, obligations, sealed)
        unreadable = index.unreadable_summary()
        if unreadable:
            from dataclasses import replace
            base = decision.summary.split("; scope: ", 1)[0]
            decision = replace(decision, summary=base + "; " + sanitize_message(unreadable))
        return decision
    except Exception as error:  # noqa: BLE001
        detail = f"internal verdict failure: {type(error).__name__}"
        findings = [Finding(item.obligation_id, item.device, "failed", "INTEGRITY_FAILED", detail)
                    for item in obligations]
        return Verdict(
            status=FAIL,
            summary=f"INTEGRITY_FAILED: {detail}",
            codes=["INTEGRITY_FAILED"],
            findings=findings,
            domains=_covered_domains(obligations, findings),
            problems=[("INTEGRITY_FAILED", detail)],
            coverage=sealed if _valid_coverage(sealed) else [],
        )


def _valid_coverage(records):
    try:
        coverage_record.validate(records)
        return True
    except (TypeError, ValueError):
        return False


def _decide(
    obligations: list[Obligation],
    index: FactIndex,
    problems: list[tuple[str, str]],
    coverage: list[dict] | None = None,
    *,
    policy: SamplingPolicy,
) -> Verdict:
    """Evaluate a stable snapshot of all inputs."""
    items = list(obligations)
    reported = []
    for code, detail in problems:
        normalized_code = str(code)
        normalized_detail = sanitize_message(detail)
        if normalized_code not in KNOWN_CODES:
            reported.append(
                (
                    "INTEGRITY_FAILED",
                    f"unrecognized failure code (type {type(normalized_code).__name__}): {normalized_detail}",
                )
            )
            continue
        reported.append((normalized_code, normalized_detail))
    codes = {code for code, _detail in reported}

    obligations_by_id: dict[str, Obligation] = {}
    for item in items:
        existing = obligations_by_id.get(item.obligation_id)
        if existing is not None:
            detail = f"obligation id {item.obligation_id!r} occurs more than once in the plan"
            reported.append(("INTEGRITY_FAILED", detail))
            codes.add("INTEGRITY_FAILED")
            continue
        obligations_by_id[item.obligation_id] = item

    findings: list[Finding] = []
    for item in items:
        finding, finding_codes = _evaluate(item, index, policy)
        findings.append(finding)
        codes.update(finding_codes)

    if not items:
        codes.add("NO_VERIFIABLE_INTENT")
        if not any(code == "NO_VERIFIABLE_INTENT" for code, _detail in reported):
            reported.append(
                (
                    "NO_VERIFIABLE_INTENT",
                    "no obligations were produced, so there is nothing to verify",
                )
            )

    ordered = _ordered(codes)
    if ordered:
        return Verdict(
            status=FAIL,
            summary=_summarize(ordered, findings, reported),
            codes=ordered,
            findings=findings,
            domains=_covered_domains(items, findings),
            problems=reported,
            coverage=coverage or [],
        )

    return Verdict(
        status=PASS,
        summary=(
            f"{counted(len(findings), 'obligation')} met on "
            f"{counted(len({item.device for item in items}), 'device')}"
        ),
        codes=[],
        findings=findings,
        domains=_covered_domains(items, findings),
        problems=[],
        coverage=coverage or [],
    )


@dataclass(frozen=True)
class Licence:
    basis: str = "none"
    scope: str = "none"
    failures: Mapping[str, str] = field(default_factory=dict)
    detail: str = ""
    terminal: bool = False

    @property
    def licensed(self) -> bool:
        return not self.failures

    @property
    def settled(self) -> bool:
        return self.licensed or self.terminal or "INTEGRITY_FAILED" in self.failures


def _evaluate(obligation: Obligation, index: FactIndex, policy: SamplingPolicy) -> tuple[Finding, set[str]]:
    licence = licence_for(obligation, index, policy)
    if not licence.licensed:
        return _failed(obligation, dict(licence.failures))
    return (Finding(obligation.obligation_id, obligation.device, "met",
                    detail=licence.detail, evidence_basis=licence.basis, evidence_scope=licence.scope), set())


_EXPIRED = {DEADLINE_EXPIRED: "CONVERGENCE_TIMEOUT", HORIZON_EXPIRED: "OBSERVATION_FAILED"}


def licence_for(obligation: Obligation, index: FactIndex, policy: SamplingPolicy) -> Licence:
    """Derive the strongest available licence from retained facts and sealed policy."""
    records = index.records_for(obligation)
    error = next((record.error for record in records if record.error), None)
    history = index.history(obligation)
    for entry in history:
        failures = _row_failures(obligation, entry, index)
        if "INTEGRITY_FAILED" in failures:
            return Licence(failures=failures)
        if failures.terminal:
            return Licence(failures=failures, terminal=True)
        if "unreadable (" in failures.get("EVIDENCE_UNAVAILABLE", ""):
            return Licence(failures=failures, terminal=entry.family is not None and not entry.family.enumerated)
    # Time running out after at least one complete round is not a failed read: a point
    # claim is judged on the last complete round, and a temporal claim did not settle.
    expired = error in _EXPIRED and bool(history)
    if not records or not history or (error and not expired):
        detail = error or "no observation was returned"
        missing = get(obligation.category).vocabulary.get(obligation.kind, obligation.kind)
        return Licence(failures={
            ("CONVERGENCE_TIMEOUT" if detail == DEADLINE_EXPIRED else "OBSERVATION_FAILED"):
            f"{missing} was not observed: {detail}"})

    final = history[-1]
    failures = _row_failures(obligation, final, index)
    detail = _proven_details(obligation, final, index) if not failures else ""
    required = obligation.required_samples
    if required is None:
        return Licence("point", "point", failures, detail)
    if isinstance(required, bool) or not isinstance(required, int) or required < 1:
        return Licence(failures={**failures, "INTEGRITY_FAILED":
                       f"obligation {obligation.obligation_id} has invalid required_samples (type {type(required).__name__})"})
    if expired:
        # A temporal row that only says "not yet" is the expiry's own failure; a row that
        # refutes keeps its code.
        missing = get(obligation.category).vocabulary.get(obligation.kind, obligation.kind)
        kept = {code: text for code, text in failures.items() if code != "CONVERGENCE_TIMEOUT"}
        pending = failures.get("CONVERGENCE_TIMEOUT")
        suffix = f" ({pending})" if pending else ""
        message = f"{missing} did not settle before the observation ended{suffix}: {error}"
        return Licence("samples", "points", {**kept, _EXPIRED[error]: message})

    interval = _age_licensed(obligation, final, policy, index) if not failures else None
    if interval is not None:
        basis, age_detail = interval
        return Licence(basis, "interval", detail="; ".join(filter(None, (detail, age_detail))))
    actual = 0
    breaking = {}
    for number, entry in enumerate(history):
        pair_failures = _counter_failures(obligation, index, policy, number) if number else {}
        if pair_failures:
            actual = 0
            breaking = pair_failures
        current = _row_failures(obligation, entry, index)
        actual = actual + 1 if not current else 0
        if current:
            breaking = {}
    sampling = {}
    if actual < required:
        sampling = breaking or {"CONVERGENCE_TIMEOUT": (
            f"{obligation.kind} required {required} consecutive healthy samples, "
            f"but the retained sample values prove {actual}")}
    return Licence("samples", "points", {**sampling, **failures}, detail if not sampling else "")


class RowFailures(dict):
    """Failure texts by code, and the codes a terminal outcome produced.

    A terminal UNKNOWN cannot change by reading again, so the claim ends without sampling to
    its deadline. The signal is data: it survives any text another row adds to the same code.
    """

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.terminal: set[str] = set()


# Said to the reader beside a terminal UNKNOWN; control flow never reads it.
UNCHANGEABLE = "; no later read can change this"


def _row_failures(obligation: Obligation, entry: CellFacts, index: FactIndex) -> RowFailures:
    failures = RowFailures()
    try:
        category = get(obligation.category)
        canonical = category.rows(obligation)
        if obligation.rows and (obligation.rows != canonical or not values_equal(
                [row.to_dict() for row in obligation.rows], [row.to_dict() for row in canonical])):
            raise ValueError("sealed obligation rows differ from the admitted derivation")
        if entry.error is not None:
            return RowFailures({"INTEGRITY_FAILED": str(entry.error)})
        for row in canonical:
            if not entry.family.enumerated:
                fact = None
                subject = row.scope if isinstance(row, SetRow) else row.subject
                label = "scoped subjects" if isinstance(row, SetRow) else row.subject.key
                reason = entry.family.context.reason_for("*") if entry.family.context is not None else "field_unreadable"
                outcome = engine.RowOutcome(RowStatus.UNKNOWN, reason)
            elif isinstance(row, SetRow):
                fact, subject = None, row.scope
                outcome = engine.evaluate_set_row(row, entry.family, index, category=category)
                label = outcome.detail or "scoped subjects"
            else:
                fact, subject = entry.family.get(row.subject), row.subject
                outcome = engine.evaluate_row(row, fact, index, category=category)
                label = row.subject.key
            # An empty population under a zero minimum is an absence claim too.
            absence = row.polarity is Polarity.ABSENT or (isinstance(row, SetRow) and row.at_least == 0)
            if (absence and outcome.status is RowStatus.PROVEN
                    and not all(index.read_for(obligation, ref).enumerates for ref in obligation.reads
                                if not index.reads[ref].read_id.startswith("platform."))):
                raise ValueError("subject absence needs an enumerating read")
            referenced = _absence_references(row, entry.family, index) if joint(row) else ()
            if (absence and outcome.status is RowStatus.PROVEN and referenced
                    and not all(read.enumerates for ref in referenced
                                for read in _reference_declarations(index, ref))):
                raise ValueError("subject absence needs an enumerating read")
            if outcome.status is RowStatus.UNKNOWN:
                reason = f"unreadable ({outcome.reason})" if outcome.reason in UNREADABLE_REASONS else outcome.reason
                if outcome.reason == "condition_unmet" and outcome.detail:
                    reason = f"condition_unmet ({outcome.detail})"
                failures["EVIDENCE_UNAVAILABLE"] = (
                    f"{label} / {row.field}: {reason}; "
                    f"evidence needed from {row.human_read} to evaluate {_expected_kind(row.expected)}")
                if outcome.reason == "reference_unavailable":
                    # The referenced family names its own device; a set row already carries it in its label.
                    if not isinstance(row, SetRow) and outcome.detail:
                        failures["EVIDENCE_UNAVAILABLE"] += f"; {outcome.detail}"
                elif outcome.reason in UNREADABLE_REASONS:
                    detail = index.unreadable_detail(subject)
                    failures["EVIDENCE_UNAVAILABLE"] += f" on {subject.device}; {detail}"
                    text = fact.text_for(row.field) if fact is not None else ""
                    if text:
                        failures["EVIDENCE_UNAVAILABLE"] += f"{'; ' if detail else ''}{text}"
                lands_in = fact.field(row.field).lands_in if fact is not None and outcome.reason == "field_missing" else None
                if lands_in:
                    failures["EVIDENCE_UNAVAILABLE"] += f"; {lands_in}"
                if outcome.terminal:
                    failures["EVIDENCE_UNAVAILABLE"] += UNCHANGEABLE
                    failures.terminal.add("EVIDENCE_UNAVAILABLE")
            elif outcome.status is RowStatus.REFUTED:
                if outcome.reason == "subject_missing":
                    # A missing referenced record is evidence only from the reads that list it.
                    members = engine.scope_members(row.scope, entry.family, index) if isinstance(row, SetRow) else ()
                    short = isinstance(members, tuple) and isinstance(row, SetRow) and len(members) < row.at_least
                    declarations = ([read for ref in referenced for read in _reference_declarations(index, ref)]
                                    if referenced and not short else
                                    [index.read_for(obligation, ref) for ref in obligation.reads
                                     if not index.reads[ref].read_id.startswith("platform.")])
                    if row.missing_code == "STATE_MISMATCH" and not all(_lists_subject(read) for read in declarations):
                        raise ValueError("subject absence needs an enumerating read")
                    failures[row.missing_code] = row.missing_detail or row.detail
                else:
                    failures[row.failure_code] = (f"{row.detail}: {outcome.detail}" if isinstance(row, SetRow) and outcome.detail else row.detail)
                    if (not isinstance(row, SetRow) and outcome.reason == "value_differs"
                            and fact is not None and row.field in fact.values and row.field not in fact.unreadable
                            and "*" not in fact.unreadable):
                        failures[row.failure_code] += f"; observed {row.field}: {observed_value(fact.values[row.field])}"
    except (ValueError, KeyError, TypeError) as error:
        failures["INTEGRITY_FAILED"] = str(error)
    return failures


def _expected_kind(expected) -> str:
    kind = expected.to_dict()["kind"]
    return f"{kind} {expected.function}" if isinstance(expected, Derived) else kind


def _absence_references(row, family, index):
    """The references a joint row's absence outcome rests on, over every member it evaluated."""
    if isinstance(row, SetRow):
        members = engine.scope_members(row.scope, family, index)
        if isinstance(members, engine.RowOutcome):
            return ()
        return tuple(dict.fromkeys(ref for fact in members for ref in engine.absence_references(
            row.for_subject(fact.subject), fact, index)))
    return engine.absence_references(row, family.get(row.subject), index)


def _reference_declarations(index, ref):
    """The declared reads of the obligation group a reference resolves to, without platform reads."""
    return [read for read in index.family_reads(ref.device, ref.category, ref.cell)
            if not read.read_id.startswith("platform.")]


def _lists_subject(read) -> bool:
    """Whether the read would print the subject if the claim held, so its absence refutes the claim.

    A read that enumerates its cell does. So does a lookup keyed only by the subject or its sealed
    intent (one bundle's members): it refutes the claim but never proves a removal, which still
    needs `enumerates`.
    """
    return read.enumerates or (bool(read.parameters) and all(
        read.sources.get(name, name) == "key" or read.sources.get(name, name).startswith("attribute:")
        for name in read.parameters))


def _proven_details(obligation, entry, index):
    details = []
    category = get(obligation.category)
    for row in category.rows(obligation):
        outcome = (engine.evaluate_set_row(row, entry.family, index, category=category) if isinstance(row, SetRow)
                   else engine.evaluate_row(row, entry.family.get(row.subject), index, category=category))
        if outcome.status is RowStatus.PROVEN and outcome.detail:
            label = "members" if isinstance(row, SetRow) else row.subject.key
            details.append(f"{label} / {row.field}: {outcome.detail}")
    return sanitize_message("; ".join(details)) if details else ""


def _accepted(*args, **kwargs):
    return engine._accepted(*args, **kwargs)


def _incarnation(*args, **kwargs):
    return engine._incarnation(*args, **kwargs)


def _pair(*args, **kwargs):
    return engine._pair(*args, **kwargs)


def _member_rows(*args, **kwargs):
    return engine._member_rows(*args, **kwargs)


def _counter_failures(obligation, index, policy, pair_number=None):
    if not any(f.role is Role.COUNTER and f.refutes_stability
               for f in get(obligation.category).fields):
        return {}
    history = index.history(obligation)
    numbers = range(1, len(history)) if pair_number is None else (pair_number,)
    for number in numbers:
        rows = _member_rows(get(obligation.category).rows(obligation), history[number].family, index)
        for row in rows or ():
            if row.temporal != "stable":
                continue
            first = history[number - 1].family.get(row.subject)
            last = history[number].family.get(row.subject)
            _status, failures = _pair(row, first, last, obligation, index, policy, number)
            if failures:
                return failures
    return {}


def _record_chain(*args, **kwargs):
    return engine._record_chain(*args, **kwargs)


def _age_licensed(obligation: Obligation, entry: CellFacts, policy: SamplingPolicy,
                  index: FactIndex):
    category = get(obligation.category)
    temporal = [row for row in category.rows(obligation) if row.temporal != "point"]
    if not temporal or any(row.ceiling != "interval" or row.witness is None for row in temporal):
        return None
    # A joint row is a bound, not a proof: two separately licensed facts prove no interval.
    if any(joint(row) for row in temporal):
        return None
    concrete = []
    for declared_row in temporal:
        members = _member_rows((declared_row,), entry.family, index)
        if members is None:
            return None
        concrete.extend((member, declared_row) for member in members)
    basis, details = "age_witness", []
    for row, declared_row in concrete:
        source = index.witness_source(obligation, row.witness)
        if source is None:
            return None
        fact = entry.family.get(row.subject)
        if fact is None:
            return None
        if engine.witness_vacuous(source, fact):
            return None
        bounds = engine.witness_bounds(source, fact, policy.clock_skew_bound_seconds)
        if bounds is None:
            return None
        certified = source.entry_for(fact.values[source.name], fact.values)
        if source.resets_on_leaving:
            accepted = _accepted(row.expected, fact)
            if (certified.when is None or certified.when.field != row.field or not all(
                    any(type(value) is type(item) and value == item for item in accepted)
                    for value in certified.when.accepted)):
                return None
        target = obligation.required_samples * policy.interval
        if not source.resets_on_leaving:
            start, span = _record_chain(declared_row, obligation, index, policy)
            if span < target:
                return None
            basis = "record_age"
            origin = "the baseline" if start == -1 else f"read {start}"
            details.append(f"{row.subject.key}: held from {origin} to read {len(index.history(obligation)) - 1} "
                           f"({span:.1f} s): same record by {source.name}, refuting counters still")
            continue
        if bounds[0] < target:
            return None
        records = index.records_for(obligation)
        final_start = min(record.rounds[-1].timing["read_started_monotonic"] for record in records)
        lower = final_start - bounds[0]
        history = index.history(obligation)
        for number, retained in enumerate(history):
            inside = all(lower <= record.rounds[number].timing["read_started_monotonic"]
                         and record.rounds[number].timing["read_ended_monotonic"] <= final_start
                         for record in records)
            if inside and _row_failures(obligation, retained, index):
                return None
            if number and all(record.rounds[number - 1].timing["read_started_monotonic"] >= lower
                              for record in records):
                earlier = _member_rows((declared_row,), history[number - 1].family, index)
                paired = _member_rows((declared_row,), retained.family, index)
                if earlier is None or paired is None or (
                        {member.subject for member in earlier} != {member.subject for member in paired}):
                    return None
                counters = [f for f in category.fields if f.role is Role.COUNTER and f.refutes_stability]
                for member in paired:
                    first = history[number - 1].family.get(member.subject)
                    last = retained.family.get(member.subject)
                    if counters and _pair(member, first, last, obligation, index, policy, number)[0] != "still":
                        return None
    return basis, "; ".join(details)


def _failed(obligation: Obligation, failures: dict[str, str]) -> tuple[Finding, set[str]]:
    codes = set(failures)
    leading = _ordered(codes)[0]
    return (
        Finding(
            obligation.obligation_id,
            obligation.device,
            "failed",
            leading,
            sanitize_message(failures[leading]),
        ),
        codes,
    )


def _ordered(codes: set[str]) -> list[str]:
    unknown = codes - KNOWN_CODES
    if unknown:
        raise ValueError("unrecognized internal failure codes")
    return [code for code in CODE_PRECEDENCE if code in codes]


def _summarize(
    codes: list[str],
    findings: list[Finding],
    problems: list[tuple[str, str]],
) -> str:
    leading = codes[0]
    for code, detail in problems:
        if code == leading:
            return sanitize_message(f"{leading}: {detail}")
    for finding in findings:
        if finding.code == leading:
            return sanitize_message(f"{leading}: {finding.detail}")
    return leading
