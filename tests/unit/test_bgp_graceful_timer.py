"""An IOS graceful shutdown timer that runs is read from the neighbor detail.

Measured on ios-01 (IOS XE 17.06.05) on 2026-11-17: while a graceful shutdown timer runs, the
session stays Established and `show running-config` prints no shutdown line for the neighbor,
whether the line was sent to the neighbor, to its peer group, or inside `address-family ipv4`.
Only `show ip bgp neighbors P` shows the timer. So the IOS session claim and the IOS no-shutdown-line
claim also read that detail, and pass only when it is a complete record of the neighbor with no
timer and a session state that agrees with the claim: the reads of one round are taken one after
another, and a timer can end between them. Every detail fixture is an unfiltered `show ip bgp neighbors 10.100.0.2` read; see
`fixtures/bgp_timer/provenance.json`.
"""
import hashlib
import json

import pytest
import verified_rows
from ansible_collections.converg.verify.plugins.plugin_utils import bindings, deciding, planning
from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import ios_bgp
from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp
from ansible_collections.converg.verify.plugins.plugin_utils.packs.base import PackError
from test_bgp_peer_groups import HOSTS, HOSTVARS, PLAIN, captured, entry_coverage, global_task
from test_bgp_replaced import FIXTURES, observe, plan_for
from test_capture_arguments import callback  # noqa: F401

IOS = "cisco.ios.ios"
TIMER = FIXTURES / "bgp_timer"
PEER = "10.100.0.2"
# The command converg sends for the neighbor. Written out, so the test reads it as a device would.
DETAIL_COMMAND = f"show ip bgp neighbors {PEER}"
RUNNING_TEXT = (f"neighbor {PEER} has a graceful shutdown timer running on ios-01, and the session will "
                "reset when the timer ends")
RUNNING_FAILURE = RUNNING_TEXT + '; observed graceful_timer: "running"'
UNKNOWN_LINE_TEXT = (f"the neighbor detail of {PEER} prints a shutdown line converg does not know, so converg "
                     "cannot tell whether a graceful shutdown timer runs")
INCOMPLETE_TEXT = (f"the neighbor detail of {PEER} is not a complete record in the form converg reads, so "
                   "converg cannot tell whether a graceful shutdown timer runs")
STATE_TEXT = (f"the neighbor detail of {PEER} on ios-01 does not show the session Established; the session "
              "changed between the reads of one round, or left Established")
ADMIN_TEXT = (f"the neighbor detail of {PEER} on ios-01 shows the session administratively shut down, so a "
              "shutdown is in force")
NOT_DESCRIBED_TEXT = (f"the neighbor detail read did not describe neighbor {PEER} in the form converg reads, so "
                      "converg cannot tell whether a graceful shutdown timer runs")


def fixture(name):
    return (TIMER / name).read_text()


def ios_commands(case, detail=None):
    """The three reads of one sample of a case, keyed by the command converg sends."""
    return {bindings.read_for(IOS, bgp.CONFIG_READ, bgp.CELL).command: fixture(f"{case}_config.txt"),
            bindings.read_for(IOS, "bgp.summary", bgp.CELL).command_for({}, bgp.CELL): fixture(f"{case}_summary.txt"),
            DETAIL_COMMAND: fixture(f"{case}_detail.txt") if detail is None else detail}


def ios_plan(callback, entry):  # noqa: F811
    host, action_name, key = HOSTS["ios"]
    (record,) = captured(callback, [(host, action_name, {"config": {"as_number": "65001", key: [entry]},
                                                         "state": "merged"})])
    return plan_for({**record, "host": host})


def decide(plan, commands):
    sealed, fragments, _ = observe(plan, commands)
    plan_rows_hold(plan)
    return deciding.reconcile(sealed, fragments)


def plan_rows_hold(plan):
    for item in plan.obligations:
        assert item.rows == bgp.rows_for(item)


def finding(decision, plan, kind):
    (obligation,) = [item for item in plan.obligations if item.kind == kind and item.peer == PEER]
    return next(item for item in decision.findings if item.obligation_id == obligation.obligation_id)


CLEAR = {"neighbor_address": PEER, "remote_as": "65002", "shutdown": {"set": False}}
CLEAR_ONLY = {"neighbor_address": PEER, "shutdown": {"set": False}}
REMOTE_ONLY = {"neighbor_address": PEER, "remote_as": "65002"}


def test_the_timer_fixtures_match_their_provenance():
    manifest = json.loads((TIMER / "provenance.json").read_text())
    assert sorted(entry["fixture"] for entry in manifest) == sorted(
        path.name for path in TIMER.iterdir() if path.suffix == ".txt")
    for entry in manifest:
        assert hashlib.sha256((TIMER / entry["fixture"]).read_bytes()).hexdigest() == entry["fixture_sha256"]
        assert (entry["device"], entry["session_log"]) == ("ios-01", "lab-2026-11-17/operator-log.md")
        if entry["fixture"].endswith("_detail.txt"):
            # Only unfiltered reads are detail fixtures; a filtered read is not a whole record.
            assert entry["command"] == DETAIL_COMMAND


# A timer runs in each of the three measured forms: on the neighbor, on its peer group while it is a
# member, and inside `address-family ipv4`. The configuration prints no shutdown line in any of them.
TIMER_CASES = ("direct_timer", "member_timer", "family_timer")


@pytest.mark.parametrize("case", TIMER_CASES)
def test_the_configuration_prints_no_line_while_a_timer_runs(case):
    parsed = ios_bgp.parse_config(fixture(f"{case}_config.txt"))
    neighbor = parsed["vrfs"]["default"]["neighbors"][PEER]
    assert neighbor["shutdown"] is False
    assert not {"shutdown_graceful", "peer_group_shutdown", "family_shutdown"} & set(neighbor)


PARSED = {
    "direct_timer_detail.txt": ("running", "Established"),
    "member_timer_detail.txt": ("running", "Established"),
    "family_timer_detail.txt": ("running", "Established"),
    "near_expiry_detail.txt": ("running", "Established"),
    "expired_detail.txt": ("none", "Idle (Admin)"),
    "after_timer_detail.txt": ("none", "Idle (Admin)"),
    "admin_detail.txt": ("none", "Idle (Admin)"),
    "no_timer_detail.txt": ("none", "Established"),
}


@pytest.mark.parametrize("name", sorted(PARSED))
def test_each_detail_fixture_parses_to_its_timer_and_state(name):
    timer, state = PARSED[name]
    parsed = bgp.parse_neighbor_detail(fixture(name))
    assert parsed == {"neighbors": {PEER: {"remote_as": 65002, "graceful_timer": timer, "state": state}}}
    bgp.validate_neighbor_detail(parsed)


DIRECT = fixture("direct_timer_detail.txt")
NO_TIMER = fixture("no_timer_detail.txt")
TIMER_LINE = "  Graceful Shutdown Timer running, schedule to reset the peer in 00:00:36 seconds\n"
COMMUNITY_LINE = "  Graceful Shutdown Community set to 100\n"
HEADER = f"BGP neighbor is {PEER},  remote AS 65002, external link\n"


def _changed(text, old, new):
    changed = text.replace(old, new, 1)
    assert changed != text
    return changed


# SYNTHETIC: each variant changes one real detail capture so that it is not the captured form.
VARIANTS = {
    "unknown-timer-wording": (_changed(DIRECT, TIMER_LINE, "  Graceful Shutdown Timer stopped\n"), "unknown_line"),
    "attribute-without-timer": (_changed(DIRECT, TIMER_LINE, ""), "unknown_line"),
    "two-timer-lines": (_changed(DIRECT, TIMER_LINE, TIMER_LINE * 2), "unknown_line"),
    "admin-beside-timer": (_changed(DIRECT, HEADER, HEADER + " Administratively shut down\n"), "unknown_line"),
    "other-shutdown-line": (_changed(NO_TIMER, HEADER, HEADER + "  Shutdown pending\n"), "unknown_line"),
    "truncated": ("\n".join(NO_TIMER.split("\n")[:40]) + "\n", "incomplete"),
    "no-record-end": (_changed(NO_TIMER, "TCP Semaphore      0x7F5C65B149E8  FREE \n", ""), "incomplete"),
    "two-state-lines": (_changed(NO_TIMER, "  BGP state = ", "  BGP state = Established\n  BGP state = "),
                        "incomplete"),
    "extra-malformed-state": (_changed(NO_TIMER, "  BGP state = ",
                                       "  BGP state = Idle, unexpected-suffix\n  BGP state = "), "incomplete"),
    "extra-indented-state": (_changed(NO_TIMER, "  BGP state = ",
                                      " BGP state = Idle\n  BGP state = "), "incomplete"),
    "missing-state": (_changed(NO_TIMER, next(line for line in NO_TIMER.splitlines(keepends=True)
                                              if line.startswith("  BGP state = ")), ""), "incomplete"),
    # A timer line is positive evidence even when the record is cut short.
    "truncated-after-the-timer": (DIRECT.split(COMMUNITY_LINE)[0] + COMMUNITY_LINE, "running"),
    "admin-beside-another-state": (_changed(NO_TIMER, HEADER, HEADER + " Administratively shut down\n"),
                                   "unknown_line"),
    "unknown-state-word": (_changed(NO_TIMER, "  BGP state = Established", "  BGP state = Closing"), "incomplete"),
}


ADMIN_LINE = " Administratively shut down\n"
# Every session state of the detail form other than Established.
DOWN_WORDS = ("Idle", "Active", "Connect", "OpenSent", "OpenConfirm")


def not_admin(word):
    """SYNTHETIC: the admin capture without its administrative line, in a state that is not Established.

    No such record was captured, so it is not a form converg reads the timer from.
    """
    text = _changed(fixture("admin_detail.txt"), ADMIN_LINE, "")
    return text if word == "Idle" else _changed(text, "  BGP state = Idle,", f"  BGP state = {word},")


@pytest.mark.parametrize("word", DOWN_WORDS)
def test_a_down_record_without_the_admin_line_is_not_read_as_no_timer(word):
    parsed = bgp.parse_neighbor_detail(not_admin(word))
    assert parsed == {"neighbors": {PEER: {"remote_as": 65002, "graceful_timer": "incomplete"}}}
    bgp.validate_neighbor_detail(parsed)


@pytest.mark.parametrize("word", DOWN_WORDS)
def test_a_down_record_without_the_admin_line_never_meets_the_no_shutdown_line_claim(callback, word):  # noqa: F811
    plan = ios_plan(callback, CLEAR)
    decision = decide(plan, ios_commands("no_timer", not_admin(word)))
    line = finding(decision, plan, bgp.NEIGHBOR_NO_SHUTDOWN_LINE)
    assert (line.status, line.code) == ("failed", "EVIDENCE_UNAVAILABLE"), line.detail
    assert INCOMPLETE_TEXT in line.detail, line.detail
    assert decision.status == "FAIL"


@pytest.mark.parametrize("case", sorted(VARIANTS))
def test_a_record_outside_the_captured_form_is_never_read_as_no_timer(case):
    text, value = VARIANTS[case]
    parsed = bgp.parse_neighbor_detail(text)
    record = parsed["neighbors"][PEER]
    assert (record["remote_as"], record["graceful_timer"]) == (65002, value)
    # The state is kept only with a record read as running or none.
    assert ("state" in record) is (value in {"running", "none"})
    bgp.validate_neighbor_detail(parsed)


# SYNTHETIC: outputs that do not describe one neighbor in the captured form. No capture shows what
# the device prints for a neighbor that is not configured.
UNDESCRIBED = {
    "empty": "",
    "device-message": "% No such neighbor or address family\n",
    "header-not-first": "% BGP context not been initialized properly.\n" + NO_TIMER,
    "two-records": NO_TIMER + NO_TIMER.replace(PEER, "10.100.0.3"),
    "extra-indented-header": _changed(NO_TIMER, HEADER,
                                       HEADER + " BGP neighbor is 10.100.0.3,  remote AS 65002, external link\n"),
    "vrf-header": _changed(NO_TIMER, HEADER, f"BGP neighbor is {PEER},  vrf RED,  remote AS 65002, external link\n"),
    "not-an-address": _changed(NO_TIMER, HEADER, "BGP neighbor is CV-PG,  remote AS 65002, external link\n"),
}


@pytest.mark.parametrize("case", sorted(UNDESCRIBED))
def test_an_output_that_describes_no_neighbor_has_no_record(case):
    parsed = bgp.parse_neighbor_detail(UNDESCRIBED[case])
    assert parsed == {"neighbors": {}}
    bgp.validate_neighbor_detail(parsed)


@pytest.mark.parametrize("text", [NO_TIMER.replace("  BGP version 4", " --More-- "), NO_TIMER + "\x1b[K"])
def test_incomplete_terminal_output_fails_the_read(text):
    with pytest.raises(PackError):
        bgp.parse_neighbor_detail(text)


@pytest.mark.parametrize("value", [
    {}, {"neighbors": []}, {"neighbors": {PEER: {}}}, {"neighbors": {PEER: {"graceful_timer": "maybe"}}},
    {"neighbors": {PEER: {"graceful_timer": "none", "state": "Established"}}},
    {"neighbors": {PEER: {"remote_as": 65002, "graceful_timer": "none", "prefixes": 0}}},
    {"neighbors": {PEER: {"remote_as": 65002, "graceful_timer": "incomplete", "state": "Established"}}},
    {"neighbors": {PEER: {"remote_as": 65002, "graceful_timer": "none", "state": "Active"}}},
    {"neighbors": {PEER: {"remote_as": 0, "graceful_timer": "none"}}},
    {"neighbors": {"CV-PG": {"graceful_timer": "none"}}},
    {"neighbors": {PEER: {"graceful_timer": "none"}, "10.100.0.3": {"graceful_timer": "none"}}},
])
def test_the_schema_admits_only_the_typed_projection(value):
    with pytest.raises(ValueError):
        bgp.validate_neighbor_detail(value)


def test_the_detail_read_is_declared_for_ios_in_the_default_cell_only():
    read = bindings.read_for(IOS, bgp.NEIGHBOR_DETAIL_READ, bgp.CELL)
    assert read.command_for({"peer": PEER}, bgp.CELL) == DETAIL_COMMAND
    assert (read.parameters, dict(read.sources), read.enumerates, read.certified) == (
        ("peer",), {"peer": "key"}, False, True)
    vrf = c.Cell.from_dict({"vrf": "RED", "afi": "ipv4", "safi": "unicast"})
    with pytest.raises(ValueError):
        bindings.read_for(IOS, bgp.NEIGHBOR_DETAIL_READ, vrf)
    with pytest.raises(ValueError):
        read.command_for({"peer": "2001:db8::2"}, bgp.CELL)
    binding = bindings.get("bgp", IOS)
    assert dict(binding.kind_reads) == {bgp.SESSION_ESTABLISHED: (bgp.NEIGHBOR_DETAIL_READ,),
                                        bgp.NEIGHBOR_NO_SHUTDOWN_LINE: (bgp.NEIGHBOR_DETAIL_READ,)}


def test_a_claim_expects_the_timer_only_where_its_binding_seals_the_detail_read():
    # The category's platform set and each binding's kind reads say the same thing, so no claim
    # expects a timer that no sealed read gives.
    assert bgp.DETAIL_PLATFORMS == {IOS}
    for binding in bindings.for_category("bgp"):
        joined = {kind for kind, extra in binding.kind_reads.items() if bgp.NEIGHBOR_DETAIL_READ in extra}
        assert joined == (set(bgp.DETAIL_KINDS) if binding.platform in bgp.DETAIL_PLATFORMS else set())
        declared = any(read.read_id == bgp.NEIGHBOR_DETAIL_READ for read in binding.reads)
        assert declared == (binding.platform in bgp.DETAIL_PLATFORMS)


@pytest.mark.parametrize("entry", [CLEAR, CLEAR_ONLY, REMOTE_ONLY], ids=["clear", "clear-only", "remote-as"])
def test_the_ios_claims_require_no_running_timer(callback, entry):  # noqa: F811
    plan = ios_plan(callback, entry)
    kinds = {bgp.SESSION_ESTABLISHED} | ({bgp.NEIGHBOR_NO_SHUTDOWN_LINE} if "shutdown" in entry else set())
    claims = [item for item in plan.obligations if item.kind in kinds]
    assert {item.kind for item in claims} == kinds
    detail = [read for read in plan.reads if read.read_id == bgp.NEIGHBOR_DETAIL_READ]
    assert [(read.parameters, read.command) for read in detail] == [({"peer": PEER}, DETAIL_COMMAND)]
    # A session the detail shows down did not stay Established: the same code as the summary's state row.
    states = {bgp.SESSION_ESTABLISHED: (c.Equals("Established"), "CONVERGENCE_TIMEOUT", STATE_TEXT),
              bgp.NEIGHBOR_NO_SHUTDOWN_LINE: (c.OneOf(frozenset({"Established", "Idle"})), "STATE_MISMATCH", ADMIN_TEXT)}
    for claim in claims:
        assert claim.expected["graceful_timer"] == "none"
        (row,) = [row for row in claim.rows if row.field == "graceful_timer"]
        assert (row.expected, row.polarity, row.temporal, row.failure_code, row.detail) == (
            c.Equals("none"), c.Polarity.ASSERTED, "point", "STATE_MISMATCH", RUNNING_TEXT)
        (row,) = [row for row in claim.rows if row.field == "detail_state"]
        assert (row.expected, row.polarity, row.temporal, row.failure_code, row.detail) == (
            states[claim.kind][0], c.Polarity.ASSERTED, "point", *states[claim.kind][1:])
        assert row.missing_code == "STATE_MISMATCH"
        assert detail[0].read in claim.reads
    # The other claims keep their reads and rows.
    for other in plan.obligations:
        if other.kind not in kinds:
            assert "graceful_timer" not in other.expected
            assert all(row.field not in {"graceful_timer", "detail_state"} for row in other.rows)
            assert detail[0].read not in other.reads


@pytest.mark.parametrize("entry", [{"neighbor_address": "10.0.0.2", "remote_as": "65002", "shutdown": False},
                                   {"neighbor_address": "10.0.0.2", "remote_as": "65002"}],
                         ids=["clear", "remote-as"])
def test_eos_plans_do_not_change(callback, entry):  # noqa: F811
    records = captured(callback, [global_task("eos", PLAIN, entry)])
    plan = planning.build_plan(records, HOSTVARS)
    assert plan.problems == []
    assert bgp.NEIGHBOR_DETAIL_READ not in {read.read_id for read in plan.reads}
    for item in plan.obligations:
        assert "graceful_timer" not in item.expected
        assert all(row.field not in {"graceful_timer", "detail_state"} for row in item.rows)
    assert verified_rows.violations(plan, records) == []


@pytest.mark.parametrize("case", TIMER_CASES)
def test_a_clear_fails_both_claims_while_a_timer_runs(callback, case):  # noqa: F811
    # The configuration prints no line and the session is Established, so both claims passed
    # before this read, while the device was about to reset the peer.
    plan = ios_plan(callback, CLEAR if case != "member_timer" else CLEAR_ONLY)
    decision = decide(plan, ios_commands(case))
    assert decision.status == "FAIL", decision.summary
    for kind in (bgp.SESSION_ESTABLISHED, bgp.NEIGHBOR_NO_SHUTDOWN_LINE):
        result = finding(decision, plan, kind)
        assert (result.status, result.code) == ("failed", "STATE_MISMATCH"), (kind, result)
        assert result.detail == RUNNING_FAILURE
    assert RUNNING_TEXT in decision.summary
    assert "CV-PG" not in decision.summary


@pytest.mark.parametrize("case", TIMER_CASES)
def test_a_remote_as_task_fails_its_session_claim_while_a_timer_runs(callback, case):  # noqa: F811
    plan = ios_plan(callback, REMOTE_ONLY if case != "member_timer" else CLEAR_ONLY)
    decision = decide(plan, ios_commands(case))
    assert decision.status == "FAIL", decision.summary
    result = finding(decision, plan, bgp.SESSION_ESTABLISHED)
    assert (result.status, result.detail) == ("failed", RUNNING_FAILURE)


@pytest.mark.parametrize("entry", [CLEAR, REMOTE_ONLY], ids=["clear", "remote-as"])
def test_a_complete_record_without_a_timer_passes(callback, entry):  # noqa: F811
    # The fixture is a session that never ran a timer: the device refused the bare graceful line.
    # No unfiltered read of a cancelled timer exists; the filtered reads after a cancel print no
    # shutdown line either.
    plan = ios_plan(callback, entry)
    decision = decide(plan, ios_commands("no_timer"))
    assert decision.status == "PASS", decision.summary
    assert finding(decision, plan, bgp.SESSION_ESTABLISHED).status == "met"
    assert "graceful" not in decision.summary


def test_after_the_timer_a_clear_fails_as_before(callback):  # noqa: F811
    # The timer ended: the session is Idle (Admin) and the configuration prints a plain line. The
    # detail shows no timer and agrees that the session is down. Each claim keeps the text of its own
    # summary or configuration row, as without this read.
    plan = ios_plan(callback, CLEAR)
    decision = decide(plan, ios_commands("after_timer"))
    assert decision.status == "FAIL", decision.summary
    line = finding(decision, plan, bgp.NEIGHBOR_NO_SHUTDOWN_LINE)
    assert (line.status, line.code) == ("failed", "STATE_MISMATCH")
    assert line.detail.endswith('observed shutdown_line: "plain"'), line.detail
    session = finding(decision, plan, bgp.SESSION_ESTABLISHED)
    assert (session.status, session.code) == ("failed", "CONVERGENCE_TIMEOUT"), session
    assert "did not reach Established" in session.detail, session.detail
    assert "graceful shutdown timer" not in decision.summary


UNREADABLE = {
    "unknown-line": (VARIANTS["unknown-timer-wording"][0], UNKNOWN_LINE_TEXT),
    "truncated": (VARIANTS["truncated"][0], INCOMPLETE_TEXT),
    "no-record": (UNDESCRIBED["device-message"], NOT_DESCRIBED_TEXT),
    # SYNTHETIC: a complete record of another neighbor answers the read for 10.100.0.2.
    "another-neighbor": (NO_TIMER.replace(PEER, "10.100.0.3"), NOT_DESCRIBED_TEXT),
    "extra-malformed-state": (VARIANTS["extra-malformed-state"][0], INCOMPLETE_TEXT),
    "extra-indented-state": (VARIANTS["extra-indented-state"][0], INCOMPLETE_TEXT),
    "extra-indented-header": (UNDESCRIBED["extra-indented-header"], NOT_DESCRIBED_TEXT),
    "missing-state": (VARIANTS["missing-state"][0], INCOMPLETE_TEXT),
}


@pytest.mark.parametrize("case", sorted(UNREADABLE))
def test_an_unreadable_detail_is_evidence_unavailable_never_no_timer(callback, case):  # noqa: F811
    detail, text = UNREADABLE[case]
    plan = ios_plan(callback, CLEAR)
    decision = decide(plan, ios_commands("no_timer", detail))
    assert decision.status == "FAIL" and "EVIDENCE_UNAVAILABLE" in decision.codes, decision.summary
    for kind in (bgp.SESSION_ESTABLISHED, bgp.NEIGHBOR_NO_SHUTDOWN_LINE):
        result = finding(decision, plan, kind)
        assert (result.status, result.code) == ("failed", "EVIDENCE_UNAVAILABLE"), (kind, result)
        assert text in result.detail, result.detail
    assert text in decision.summary


REMOVALS = {
    "session-timer-row": (bgp.SESSION_ESTABLISHED, "graceful_timer"),
    "session-state-row": (bgp.SESSION_ESTABLISHED, "detail_state"),
    "session-detail-read": (bgp.SESSION_ESTABLISHED, "read"),
    "line-timer-row": (bgp.NEIGHBOR_NO_SHUTDOWN_LINE, "graceful_timer"),
    "line-state-row": (bgp.NEIGHBOR_NO_SHUTDOWN_LINE, "detail_state"),
    "line-detail-read": (bgp.NEIGHBOR_NO_SHUTDOWN_LINE, "read"),
}


@pytest.mark.parametrize("case", sorted(REMOVALS))
def test_the_shutdown_leaf_needs_both_detail_guards_on_both_claims(callback, case):  # noqa: F811
    from dataclasses import replace

    host, action_name, key = HOSTS["ios"]
    records = captured(callback, [(host, action_name, {"config": {"as_number": "65001", key: [CLEAR]},
                                                       "state": "merged"})])
    plan = planning.build_plan(records, HOSTVARS)
    assert entry_coverage(plan, 1, f"config.{key}[0]")[f"config.{key}[0].shutdown.set"] == ("verified", None)
    assert verified_rows.violations(plan, records) == []
    # A plan whose claim lost one guard, or the detail read itself, does not support the leaf.
    kind, removed = REMOVALS[case]
    detail = {read.read for read in plan.reads if read.read_id == bgp.NEIGHBOR_DETAIL_READ}
    plan.obligations = [
        item if item.kind != kind else replace(
            item, rows=tuple(row for row in item.rows if row.field != removed),
            reads=tuple(ref for ref in item.reads if removed != "read" or ref not in detail))
        for item in plan.obligations]
    assert [(item["paths"], item["needs"]) for item in verified_rows.violations(plan, records)] == [
        ([f"config.{key}[0].shutdown.set"], "neighbor_detail")]


# SYNTHETIC contradictory read control: configuration and summary from before expiry with
# detail from after expiry. This tests row disagreement, not chronology: the CLEAR plan reads
# detail before summary. Actual ordered expiry is tested separately with expiry_commands().
TRANSITION = {**ios_commands("near_expiry"), DETAIL_COMMAND: fixture("expired_detail.txt")}
# The default dwell is 3 samples 5 s apart. With a deadline shorter than one interval the run has one
# complete round, and the summary's certified age (269 s) already exceeds the dwell, so the age
# shortcut would accept the session from that one round.
ONE_ROUND = planning.SamplingPolicy(initial_delay=0, interval=5, deadline=4)
# A dwell longer than the summary's age: the claim needs three consecutive healthy samples.
SAMPLED = planning.SamplingPolicy(initial_delay=0, interval=100, deadline=400, required_samples=3)


def expiry_commands(plan):
    """Synthetic one-time expiry between the plan's two state reads.

    Bodies are measured captures, but this interleaving is not a new lab capture.
    All subsequent reads use the post-expiry bodies, never the earlier sample.
    """
    state_reads = [read.command for read in plan.reads
                   if read.read_id in {'bgp.summary', bgp.NEIGHBOR_DETAIL_READ}]
    assert len(state_reads) == 2
    before, after = ios_commands('near_expiry'), ios_commands('after_timer')

    class Expiry(dict):
        def __init__(self):
            super().__init__(before)
            self.expired = False

        def __getitem__(self, command):
            if command == state_reads[1]:
                self.expired = True
            return (after if self.expired else before)[command]

    return Expiry()


def policy_plan(callback, entries, policy):  # noqa: F811
    host, action_name, key = HOSTS["ios"]
    records = captured(callback, [(host, action_name, {"config": {"as_number": "65001", key: list(entries)},
                                                       "state": "merged"})])
    plan = planning.build_plan([{**record, "host": host} for record in records], HOSTVARS,
                               sampling_policy=policy, preservation_enabled=False)
    assert not plan.problems, plan.problems
    plan.run_id, plan.observation_started_at = "bgp-timer", 0
    return plan


def test_the_dwell_policies_reach_both_licence_paths(callback):  # noqa: F811
    # Controls: a consistent record passes in one round through the age shortcut, and over three
    # samples when the dwell exceeds its age.
    one = policy_plan(callback, [CLEAR], ONE_ROUND)
    decision = decide(one, ios_commands("no_timer"))
    assert decision.status == "PASS", decision.summary
    assert finding(decision, one, bgp.SESSION_ESTABLISHED).evidence_scope == "interval"
    sampled = policy_plan(callback, [CLEAR], SAMPLED)
    decision = decide(sampled, ios_commands("no_timer"))
    assert decision.status == "PASS", decision.summary
    assert finding(decision, sampled, bgp.SESSION_ESTABLISHED).evidence_scope == "points"


@pytest.mark.parametrize("policy", [ONE_ROUND, SAMPLED, None], ids=["age-shortcut", "samples", "default-test"])
@pytest.mark.parametrize("entry", [CLEAR, REMOTE_ONLY], ids=["clear", "remote-as"])
def test_contradictory_detail_and_summary_never_pass(callback, policy, entry):  # noqa: F811
    plan = policy_plan(callback, [entry], policy) if policy else ios_plan(callback, entry)
    decision = decide(plan, TRANSITION)
    assert decision.status == "FAIL", decision.summary
    session = finding(decision, plan, bgp.SESSION_ESTABLISHED)
    assert session.status == "failed" and STATE_TEXT in session.detail, session.detail
    if "shutdown" in entry:
        line = finding(decision, plan, bgp.NEIGHBOR_NO_SHUTDOWN_LINE)
        assert (line.status, line.code) == ("failed", "STATE_MISMATCH")
        assert line.detail == ADMIN_TEXT + '; observed detail_state: "Idle (Admin)"', line.detail


@pytest.mark.parametrize("policy", [ONE_ROUND, SAMPLED], ids=["age-shortcut", "samples"])
def test_the_age_shortcut_never_bypasses_the_timer_guard(callback, policy):  # noqa: F811
    # The direct timer's summary age (3 min 59 s) also exceeds the default dwell.
    plan = policy_plan(callback, [CLEAR], policy)
    decision = decide(plan, ios_commands("direct_timer"))
    assert decision.status == "FAIL", decision.summary
    for kind in (bgp.SESSION_ESTABLISHED, bgp.NEIGHBOR_NO_SHUTDOWN_LINE):
        assert finding(decision, plan, kind).detail == RUNNING_FAILURE


def test_a_different_remote_as_in_the_detail_cannot_be_joined(callback):  # noqa: F811
    # SYNTHETIC: the no-timer record with another remote AS in its header.
    detail = _changed(NO_TIMER, "remote AS 65002", "remote AS 65009")
    plan = ios_plan(callback, CLEAR)
    decision = decide(plan, ios_commands("no_timer", detail))
    assert decision.status == "FAIL" and "EVIDENCE_UNAVAILABLE" in decision.codes, decision.summary
    texts = {bgp.SESSION_ESTABLISHED: "the session summary", bgp.NEIGHBOR_NO_SHUTDOWN_LINE: "the router bgp configuration"}
    for kind, other in texts.items():
        result = finding(decision, plan, kind)
        assert (result.status, result.code) == ("failed", "EVIDENCE_UNAVAILABLE")
        assert (f"the neighbor detail of {PEER} shows remote AS 65009, but {other} shows 65002, so converg "
                "cannot join the two reads") in result.detail, result.detail


# SYNTHETIC: a second neighbor 10.100.0.3, built from the real rows of 10.100.0.2 with only the
# address changed: a summary row, configuration lines and the complete no-timer record.
OTHER = "10.100.0.3"
OTHER_COMMAND = f"show ip bgp neighbors {OTHER}"


def two_peers(details):
    commands = ios_commands("direct_timer")
    config_key, summary_key = list(commands)[:2]
    summary = commands[summary_key]
    (row,) = [line for line in summary.split("\n") if line.startswith(PEER)]
    commands[summary_key] = _changed(summary, row + "\n", row + "\n" + row.replace(PEER, OTHER.ljust(len(PEER))) + "\n")
    commands[config_key] = _changed(_changed(commands[config_key], f" neighbor {PEER} remote-as 65002\n",
                                             f" neighbor {PEER} remote-as 65002\n neighbor {OTHER} remote-as 65002\n"),
                                    f"  neighbor {PEER} activate\n",
                                    f"  neighbor {PEER} activate\n  neighbor {OTHER} activate\n")
    del commands[DETAIL_COMMAND]
    commands.update(details)
    return commands


RUNNING_P = fixture("direct_timer_detail.txt")
CLEAR_Q = NO_TIMER.replace(PEER, OTHER)
# What each neighbor's own claims must decode, per case: a value, or the unreadable text.
PEER_CASES = {
    "own-records": ({DETAIL_COMMAND: RUNNING_P, OTHER_COMMAND: CLEAR_Q}, {PEER: "running", OTHER: "none"}),
    "swapped": ({DETAIL_COMMAND: CLEAR_Q, OTHER_COMMAND: RUNNING_P}, {PEER: NOT_DESCRIBED_TEXT,
                                                                       OTHER: NOT_DESCRIBED_TEXT.replace(PEER, OTHER)}),
    "p-empty": ({DETAIL_COMMAND: "", OTHER_COMMAND: CLEAR_Q}, {PEER: NOT_DESCRIBED_TEXT, OTHER: "none"}),
    # The device gives no answer to P's read: the test reader raises for it.
    "p-omitted": ({OTHER_COMMAND: CLEAR_Q}, {PEER: None, OTHER: None}),
}
SHAPES = {
    "p-shutdown-q-remote-as": ([CLEAR_ONLY], [{"neighbor_address": OTHER, "remote_as": "65002"}]),
    "p-remote-as-q-shutdown": ([REMOTE_ONLY], [{"neighbor_address": OTHER, "shutdown": {"set": False}}]),
}
DETAIL_KINDS = {bgp.SESSION_ESTABLISHED, bgp.NEIGHBOR_NO_SHUTDOWN_LINE}


@pytest.mark.parametrize("reverse", [False, True], ids=["p-task-first", "q-task-first"])
@pytest.mark.parametrize("shape", sorted(SHAPES))
@pytest.mark.parametrize("case", sorted(PEER_CASES))
def test_each_claim_reads_only_its_own_neighbor_detail(callback, case, shape, reverse):  # noqa: F811
    from ansible_collections.converg.verify.plugins.plugin_utils import facts

    host, action_name, key = HOSTS["ios"]
    tasks = [(host, action_name, {"config": {"as_number": "65001", key: entries}, "state": "merged"})
             for entries in SHAPES[shape]]
    records = captured(callback, tasks[::-1] if reverse else tasks)
    plan = plan_for(*({**record, "host": host} for record in records))
    details = {read.parameters["peer"]: read.read for read in plan.reads if read.read_id == bgp.NEIGHBOR_DETAIL_READ}
    assert set(details) == {PEER, OTHER}
    claims = [item for item in plan.obligations if item.kind in DETAIL_KINDS]
    for item in claims:
        # Each claim seals the detail read of its own neighbor, and no other.
        assert [ref for ref in item.reads if ref in details.values()] == [details[item.peer]]
    sent, expected = PEER_CASES[case]
    sealed, fragments, observations = observe(plan, two_peers(sent))
    decision = deciding.reconcile(sealed, fragments)
    assert decision.status == "FAIL", decision.summary
    index = facts.FactIndex(plan.reads, observations, plan.obligations)
    for item in claims:
        mine, other = item.peer, OTHER if item.peer == PEER else PEER
        result = next(found for found in decision.findings if found.obligation_id == item.obligation_id)
        if mine == PEER:
            assert result.status == "failed", result
        history = index.history(item)
        if expected[mine] is None:
            assert result.status == "failed" and "read failed" in result.detail, result
            continue
        family = history[-1].family
        own = family.get(c.SubjectKey("ios-01", bgp.CELL, mine))
        if expected[mine] in {"running", "none"}:
            assert own.values["graceful_timer"] == expected[mine]
            assert own.values["detail_state"] == "Established"
        else:
            assert "graceful_timer" not in own.values and own.text_for("graceful_timer") == expected[mine]
        # The other neighbor's record in this claim's family takes nothing from any detail read.
        neighbor = family.get(c.SubjectKey("ios-01", bgp.CELL, other))
        assert not {"graceful_timer", "detail_state"} & (set(neighbor.values) | set(neighbor.unreadable))
        if item.kind == bgp.NEIGHBOR_NO_SHUTDOWN_LINE and expected[mine] == "none":
            assert result.status == "met", result


def test_a_readable_detail_never_clears_an_unreadable_shutdown_line(callback):  # noqa: F811
    # The earlier refusals stay: a peer group's shutdown line, a family shutdown line and a peer
    # template keep the no-shutdown-line claim undecided, whatever the detail shows.
    from test_bgp_shutdown_only import (
        FAMILY_TEXT,
        INHERITED,
        REVIEW_FAMILY,
        TEMPLATE_CONFIG,
        grouped,
    )

    summary = (FIXTURES / "ios_bgp_summary_established.txt").read_text()
    configs = {
        "group": (grouped("shutdown graceful 600"), INHERITED),
        "family": (REVIEW_FAMILY.replace("10.0.0.2", PEER), FAMILY_TEXT.replace("10.0.0.2", PEER)),
        "template": (TEMPLATE_CONFIG.replace("10.0.0.2", PEER), bgp.TEMPLATE_DETAIL),
    }
    for name, (config, text) in configs.items():
        plan = ios_plan(callback, CLEAR_ONLY)
        commands = ios_commands("no_timer")
        config_key, summary_key = list(commands)[:2]
        commands.update({config_key: config, summary_key: summary})
        decision = decide(plan, commands)
        line = finding(decision, plan, bgp.NEIGHBOR_NO_SHUTDOWN_LINE)
        assert (line.status, line.code) == ("failed", "EVIDENCE_UNAVAILABLE"), (name, line)
        assert text in line.detail, (name, line.detail)
        assert finding(decision, plan, bgp.SESSION_ESTABLISHED).status == "met", name


# SYNTHETIC: the no-timer sample with two more rows built from the real row of 10.100.0.2: a named
# neighbor the run shuts down (Idle (Admin)), and an unnamed neighbor 10.100.0.4 that the run never
# names and that stays Established. Claims follow the neighbor order, so the shut neighbor's address
# decides which session claim of the cell is last. The baseline holds the same summary 20 s earlier.
SURVIVOR = "10.100.0.4"
SHUT = {"established-last": "10.100.0.1", "admin-down-last": "10.100.0.3"}


def survivor_summary(shut, age="00:00:35"):
    summary = fixture("no_timer_summary.txt")
    (row,) = [line for line in summary.split("\n") if line.startswith(PEER)]
    down = row.replace(PEER, shut.ljust(len(PEER))).replace("        0", " Idle (Admin)")
    assert down.endswith("Idle (Admin)")
    rows = f"{row}\n{down}\n{row.replace(PEER, SURVIVOR.ljust(len(PEER)))}\n".replace("00:00:35", age)
    return _changed(summary, row + "\n", rows)


@pytest.mark.parametrize("order", ["established-last", "admin-down-last"])
def test_a_baseline_keeps_the_survivor_and_the_deletion_counts(callback, order):  # noqa: F811
    import itertools

    from ansible_collections.converg.verify.plugins.plugin_utils import baseline, packs
    from ansible_collections.converg.verify.plugins.plugin_utils.records import (
        Acquisition,
        Observation,
    )
    from read_fixtures import timing

    shut = SHUT[order]
    summary_command = bindings.read_for(IOS, "bgp.summary", bgp.CELL).command
    commands = {**ios_commands("no_timer"), summary_command: survivor_summary(shut)}
    before = {**commands, summary_command: survivor_summary(shut, "00:00:15")}
    ticks = itertools.count()

    def reader(command, timeout):
        if command in before:
            return before[command]
        raise RuntimeError("fixture read unavailable")

    document = baseline.collect("ios-01", IOS, reader, now=lambda: 1 + next(ticks) / 1000)
    host, action_name, key = HOSTS["ios"]
    entries = [CLEAR, {"neighbor_address": shut, "remote_as": "65002", "shutdown": {"set": True}}]
    (record,) = captured(callback, [(host, action_name, {"config": {"as_number": "65001", key: entries},
                                                         "state": "merged"})])
    record = {**record, "host": host, "start_status": "paired", "started_monotonic": 10.0, "ended_monotonic": 10.5}
    plan = planning.build_plan([record], HOSTVARS, baseline=[document], preservation_enabled=True,
                               sampling_policy=planning.SamplingPolicy(initial_delay=0, required_samples=1))
    assert not plan.problems, plan.problems
    assert "rejected" not in plan.baseline["ios-01"], plan.baseline
    last = [item.kind for item in plan.obligations if item.kind in {bgp.SESSION_ESTABLISHED, bgp.SESSION_ADMIN_DOWN}]
    assert last[-1] == (bgp.SESSION_ESTABLISHED if order == "established-last" else bgp.SESSION_ADMIN_DOWN)
    plan.run_id, plan.observation_started_at = "bgp-timer-baseline", 12
    pack = packs.for_platform(IOS)
    observations = []
    for number, planned in enumerate(plan.reads):
        declared = bindings.read_for(planned.platform, planned.read_id, planned.cell)
        observations.append(Observation(planned.read, "ios-01", pack.name, pack.version, (
            Acquisition(0, declared.parse(commands[planned.command]), timing(20 + number, 20.1 + number)),)))
    sealed = json.loads(json.dumps({**plan.to_dict(), "digest": plan.digest()}))
    fragment = {"device": "ios-01", "plan_digest": plan.digest(), "observations": [item.to_dict() for item in observations]}
    result = deciding.reconcile(sealed, [fragment], baseline=[document])
    assert result.status == "PASS", result.summary
    findings = result.preservation["findings"]
    # The survivor alone is judged by preservation, against the baseline; nothing was deleted.
    assert [item["peer"] for item in findings] == [SURVIVOR], findings
    assert "baseline" in findings[0]["evidence"], findings[0]
    counts = result.preservation["counts"]
    assert sum(counts.get(name, 0) for name in ("refuted", "unknown")) == 0, counts
    assert result.preservation["cells"] == [{"device": "ios-01", **bgp.CELL.to_dict(), "population": "present_at_read"}]
