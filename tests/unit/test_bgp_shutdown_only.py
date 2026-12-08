"""A BGP neighbor entry that names a shutdown setting and no remote AS is verified.

The claim reads the same summary state row that proves a shut neighbor today. It has no
remote AS row and states no remote AS. Under `replaced` the module strips the neighbor's
remote AS, so the result depends on what the device held before, and converg claims
nothing about the neighbor. Each case compares the plan with and without the entry.
"""
import json
import re

import bgp_detail
import pytest
import verified_rows
from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
from ansible_collections.converg.verify.plugins.plugin_utils import deciding, planning, spool
from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp
from test_bgp_peer_groups import (
    EOS_AF,
    HOSTS,
    HOSTVARS,
    MEMBER,
    MEMBER_REASON,
    NAMED_2,
    PLAIN,
    VRF_PLAIN,
    af_args,
    assert_no_verified_row_without_a_claim,
    captured,
    entry_coverage,
    global_task,
    intents,
    legacy_withdrawals,
    obligations,
    plan_of,
    reads,
    task_rows,
)
from test_bgp_replaced import FIXTURES, observe, plan_for
from test_capture_arguments import callback  # noqa: F401
from test_deciding import action, decided_run, enforce_action

NO_REMOTE_REASON = "remote_as_not_named"
REPLACED_REASON = "remote_as_reset_by_replace"
NOT_ACTIVATED_REASON = "not_activated_in_family"
SHUT = {"ios": {"neighbor_address": "10.0.0.2", "shutdown": {"set": True}},
        "eos": {"neighbor_address": "10.0.0.2", "shutdown": True}}
OPEN = {"ios": {"neighbor_address": "10.0.0.2", "shutdown": {"set": False}},
        "eos": {"neighbor_address": "10.0.0.2", "shutdown": False}}
SHUTDOWN_LEAF = {"ios": "shutdown.set", "eos": "shutdown"}
MISSING = ("neighbor {peer} has no row in the IPv4 unicast summary on {device}; it is either not "
           "configured or not activated in IPv4 unicast, and this read cannot tell which.")


def about(plan, peer):
    return [item for item in plan.obligations if item.peer == peer]


def without_peer(plan, peer):
    return [item.to_dict() for item in plan.obligations if item.peer != peer]


# An IOS session claim also reads the neighbor detail, so it carries the two detail guards first.
DETAIL_GUARDS = ["graceful_timer", "detail_state"]


def only_state_row(obligation, value, temporal):
    guards = DETAIL_GUARDS if "graceful_timer" in obligation.expected else []
    assert [item.field for item in obligation.rows] == [*guards, "state"]
    row = obligation.rows[-1]
    assert (row.field, row.expected, row.temporal) == ("state", c.Equals(value), temporal)
    assert row.missing_detail == MISSING.format(peer=obligation.peer, device=obligation.device)
    assert row.missing_code == "STATE_MISMATCH"
    return row


def leaves_verified(plan, sequence, prefix, vendor):
    assert entry_coverage(plan, sequence, prefix) == {
        f"{prefix}.neighbor_address": ("verified", None),
        f"{prefix}.{SHUTDOWN_LEAF[vendor]}": ("verified", None)}


@pytest.mark.parametrize("vendor", ["ios", "eos"])
def test_a_shutdown_only_task_after_a_plain_task_claims_the_administrative_shutdown(callback, vendor):  # noqa: F811
    key = HOSTS[vendor][2]
    with_entry = plan_of(callback, [global_task(vendor, PLAIN), global_task(vendor, SHUT[vendor])])
    without = plan_of(callback, [global_task(vendor, PLAIN), global_task(vendor)])
    assert with_entry.problems == without.problems == []
    (session,) = about(with_entry, "10.0.0.2")
    assert (session.kind, dict(session.expected), session.cell) == (bgp.SESSION_ADMIN_DOWN, {}, bgp.CELL)
    only_state_row(session, "Idle (Admin)", "samples")
    # Everything else keeps exactly its obligations, reads and coverage.
    assert without_peer(with_entry, "10.0.0.2") == obligations(without)
    assert reads(with_entry) == reads(without)
    assert intents(with_entry, {(HOSTS[vendor][0], "10.0.0.2")}) == intents(without)
    assert [item for item in with_entry.coverage if item["sequence"] == 1] == [
        item for item in without.coverage if item["sequence"] == 1]
    leaves_verified(with_entry, 2, f"config.{key}[0]", vendor)
    assert set(task_rows(with_entry, 2).values()) == {("verified", None)}
    assert_no_verified_row_without_a_claim(with_entry, {}, NO_REMOTE_REASON)


@pytest.mark.parametrize("vendor", ["ios", "eos"])
@pytest.mark.parametrize("shutdown", [True, False], ids=["shut", "enabled"])
def test_a_shutdown_only_task_alone_claims_the_process_and_the_session(callback, vendor, shutdown):  # noqa: F811
    entry = SHUT[vendor] if shutdown else OPEN[vendor]
    plan = plan_of(callback, [global_task(vendor, entry)])
    host = HOSTS[vendor][0]
    assert plan.problems == []
    kind = bgp.SESSION_ADMIN_DOWN if shutdown else bgp.SESSION_ESTABLISHED
    # An IOS `set: false` also claims, from the configuration, that no shutdown line remains. Both IOS
    # claims of an Established session also need the neighbor detail to show no graceful timer.
    detail = {"graceful_timer": "none"} if vendor == "ios" and not shutdown else {}
    line = [(bgp.NEIGHBOR_NO_SHUTDOWN_LINE, "10.0.0.2", detail)] if vendor == "ios" and not shutdown else []
    assert [(item.kind, item.peer, dict(item.expected)) for item in plan.obligations] == [
        *line, (bgp.PROCESS_PRESENT, "", {"local_as": int(global_task(vendor)[2]["config"]["as_number"])}),
        (kind, "10.0.0.2", detail)]
    session = plan.obligations[-1]
    row = only_state_row(session, "Idle (Admin)" if shutdown else "Established",
                         "samples" if shutdown else "stable")
    assert row.witness == (None if shutdown else "age")
    # The reads are exactly those of the same entry with a remote AS: no new read.
    named = plan_of(callback, [global_task(vendor, {**entry, "remote_as": "65002"})])
    assert reads(plan) == reads(named)
    assert {item.device for item in plan.obligations} == {host}
    leaves_verified(plan, 1, f"config.{HOSTS[vendor][2]}[0]", vendor)
    assert set(task_rows(plan, 1).values()) == {("verified", None)}


@pytest.mark.parametrize("vendor", ["ios", "eos"])
def test_shutdown_false_beside_a_plain_neighbor_claims_an_established_session(callback, vendor):  # noqa: F811
    with_entry = plan_of(callback, [global_task(vendor, PLAIN, OPEN[vendor])])
    without = plan_of(callback, [global_task(vendor, PLAIN)])
    *line, session = about(with_entry, "10.0.0.2")
    assert (session.kind, dict(session.expected)) == (
        bgp.SESSION_ESTABLISHED, {"graceful_timer": "none"} if vendor == "ios" else {})
    only_state_row(session, "Established", "stable")
    assert without_peer(with_entry, "10.0.0.2") == obligations(without)
    # On IOS the configuration claim adds the configuration read (the plain neighbor's session claim
    # already reads a neighbor detail); EOS needs no new read.
    assert [item.kind for item in line] == ([bgp.NEIGHBOR_NO_SHUTDOWN_LINE] if vendor == "ios" else [])
    assert {read.read_id for read in with_entry.reads} - {read.read_id for read in without.reads} == (
        {bgp.CONFIG_READ} if vendor == "ios" else set())
    if vendor == "eos":
        assert reads(with_entry) == reads(without)
    leaves_verified(with_entry, 1, f"config.{HOSTS[vendor][2]}[1]", vendor)


@pytest.mark.parametrize("beside", [True, False], ids=["beside-a-vrf-neighbor", "alone-in-the-vrf"])
def test_an_eos_vrf_shutdown_only_neighbor_is_claimed_in_its_vrf(callback, beside):  # noqa: F811
    shut = {"neighbor_address": "10.1.0.2", "shutdown": True}
    others = [VRF_PLAIN] if beside else []
    with_entry = plan_of(callback, [global_task("eos", PLAIN, vrfs=[{"vrf": "BLUE", "neighbor": [*others, shut]}])])
    without = plan_of(callback, [global_task("eos", PLAIN, vrfs=[{"vrf": "BLUE", "neighbor": others}])])
    assert with_entry.problems == []
    (session,) = about(with_entry, "10.1.0.2")
    assert (session.kind, dict(session.expected), session.cell.to_dict()["vrf"]) == (
        bgp.SESSION_ADMIN_DOWN, {}, "BLUE")
    (row,) = session.rows
    assert row.missing_detail == MISSING.format(peer="10.1.0.2", device="eos-01")
    if beside:
        assert without_peer(with_entry, "10.1.0.2") == obligations(without)
        assert reads(with_entry) == reads(without)
    else:
        # Alone in its VRF, the neighbor brings the VRF's process claim and summary read, as a
        # neighbor with a remote AS does.
        named = plan_of(callback, [global_task("eos", PLAIN, vrfs=[{"vrf": "BLUE", "neighbor": [
            {**shut, "remote_as": "65022"}]}])])
        assert without_peer(with_entry, "10.1.0.2") == without_peer(named, "10.1.0.2")
        assert reads(with_entry) == reads(named)
        assert [item.kind for item in with_entry.obligations if item.cell.to_dict()["vrf"] == "BLUE"] == [
            bgp.PROCESS_PRESENT, bgp.SESSION_ADMIN_DOWN]
    leaves_verified(with_entry, 1, f"config.vrfs[0].neighbor[{len(others)}]", "eos")


def test_an_activation_and_a_shutdown_without_a_remote_as_claim_both(callback):  # noqa: F811
    activation = ("eos-01", EOS_AF, af_args({"peer": "10.0.0.2", "activate": True}))
    plan = plan_of(callback, [activation, global_task("eos", SHUT["eos"])])
    assert plan.problems == []
    assert [(item.kind, dict(item.expected)) for item in about(plan, "10.0.0.2")] == [
        (bgp.NEIGHBOR_ACTIVATED, {}), (bgp.SESSION_ADMIN_DOWN, {})]
    only_state_row(about(plan, "10.0.0.2")[1], "Idle (Admin)", "samples")
    leaves_verified(plan, 2, "config.neighbor[0]", "eos")
    assert_no_verified_row_without_a_claim(plan, {}, NO_REMOTE_REASON)
    # An activation alone, or with an entry that names no shutdown, keeps its activation claim only.
    for second in ([], [global_task("eos", {"neighbor_address": "10.0.0.2"})]):
        alone = plan_of(callback, [activation, *second])
        assert [item.kind for item in about(alone, "10.0.0.2")] == [bgp.NEIGHBOR_ACTIVATED]


@pytest.mark.parametrize("activation_first", [True, False], ids=["activation-first", "shutdown-first"])
def test_a_deactivated_neighbor_with_a_shutdown_and_no_remote_as_gets_no_session_claim(callback, activation_first):  # noqa: F811
    # Only EOS has an address family adapter, so only EOS can write this shape.
    deactivation = ("eos-01", EOS_AF, af_args({"peer": "10.0.0.2", "activate": False}))
    tasks = [deactivation, global_task("eos", SHUT["eos"])]
    plan = plan_of(callback, tasks if activation_first else tasks[::-1])
    shutdown = 2 if activation_first else 1
    assert legacy_withdrawals(plan, shutdown)["config.neighbor[0].shutdown"] == NOT_ACTIVATED_REASON
    assert plan.problems == []
    # The family summary does not list a peer that is not activated in it, so no session claim.
    assert [(item.kind, dict(item.expected)) for item in about(plan, "10.0.0.2")] == [
        (bgp.NEIGHBOR_NOT_ACTIVATED, {})]
    assert entry_coverage(plan, shutdown, "config.neighbor[0]") == {
        "config.neighbor[0].neighbor_address": ("verified", None),
        "config.neighbor[0].shutdown": ("unclaimed", NOT_ACTIVATED_REASON)}
    assert set(entry_coverage(plan, 3 - shutdown, "config.address_family[0].neighbor[0]").values()) == {
        ("verified", None)}
    assert task_rows(plan, shutdown)[None] == ("verified", None)


def test_a_deactivated_neighbor_with_a_remote_as_keeps_only_its_shutdown_unclaimed(callback):  # noqa: F811
    deactivation = ("eos-01", EOS_AF, af_args({"peer": "10.0.0.2", "activate": False}))
    plan = plan_of(callback, [deactivation, global_task("eos", {**NAMED_2, "shutdown": True})])
    assert [(item.kind, dict(item.expected)) for item in about(plan, "10.0.0.2")] == [
        (bgp.NEIGHBOR_NOT_ACTIVATED, {"remote_as": 65002})]
    # No session claim exists, so the shutdown leaf has nothing behind it. The remote AS is
    # still checked on the activation read.
    assert entry_coverage(plan, 2, "config.neighbor[0]") == {
        "config.neighbor[0].neighbor_address": ("verified", None),
        "config.neighbor[0].remote_as": ("verified", None),
        "config.neighbor[0].shutdown": ("unclaimed", NOT_ACTIVATED_REASON)}


@pytest.mark.parametrize("vendor", ["ios", "eos"])
def test_a_member_with_a_shutdown_still_claims_nothing(callback, vendor):  # noqa: F811
    member = {**MEMBER, "shutdown": SHUT[vendor]["shutdown"]}
    plan = plan_of(callback, [global_task(vendor, PLAIN, member)])
    assert about(plan, "10.0.0.2") == []
    assert_no_verified_row_without_a_claim(plan, {1: (f"config.{HOSTS[vendor][2]}[1]",)}, MEMBER_REASON)


@pytest.mark.parametrize("vendor", ["ios", "eos"])
@pytest.mark.parametrize("shutdown", [True, False], ids=["shut", "enabled"])
def test_a_replaced_shutdown_only_entry_stays_named_and_claims_nothing(callback, vendor, shutdown):  # noqa: F811
    entry = SHUT[vendor] if shutdown else OPEN[vendor]
    key = HOSTS[vendor][2]
    with_entry = plan_of(callback, [global_task(vendor, PLAIN, entry, state="replaced")])
    without = plan_of(callback, [global_task(vendor, PLAIN, state="replaced")])
    assert with_entry.problems == []
    assert about(with_entry, "10.0.0.2") == []
    (absence,) = [item for item in with_entry.obligations if item.kind == bgp.NEIGHBOR_UNNAMED_ABSENT]
    assert absence.expected["named"] == ("10.0.0.2", "10.0.0.9")
    rest = [item for item in obligations(with_entry) if item["kind"] != bgp.NEIGHBOR_UNNAMED_ABSENT]
    assert rest == [item for item in obligations(without) if item["kind"] != bgp.NEIGHBOR_UNNAMED_ABSENT]
    assert reads(with_entry) == reads(without)
    assert_no_verified_row_without_a_claim(with_entry, {1: (f"config.{key}[1]",)}, REPLACED_REASON)
    assert set(entry_coverage(with_entry, 1, f"config.{key}[0]").values()) == {("verified", None)}


@pytest.mark.parametrize("vendor", ["ios", "eos"])
@pytest.mark.parametrize("replaced_first", [True, False], ids=["replaced-first", "merged-first"])
def test_a_replaced_shutdown_only_entry_and_a_merged_one_claim_nothing(callback, vendor, replaced_first):  # noqa: F811
    key = HOSTS[vendor][2]
    tasks = [global_task(vendor, PLAIN, SHUT[vendor], state="replaced"), global_task(vendor, SHUT[vendor])]
    plan = plan_of(callback, tasks if replaced_first else tasks[::-1])
    replaced, merged = (1, 2) if replaced_first else (2, 1)
    assert plan.problems == [] and about(plan, "10.0.0.2") == []
    assert_no_verified_row_without_a_claim(
        plan, {replaced: (f"config.{key}[1]",), merged: (f"config.{key}[0]",)}, REPLACED_REASON)


def test_a_replaced_shutdown_only_entry_keeps_an_activation_claim_and_drops_its_shutdown_leaf(callback):  # noqa: F811
    activation = ("eos-01", EOS_AF, af_args({"peer": "10.0.0.2", "activate": True}))
    plan = plan_of(callback, [activation, global_task("eos", PLAIN, SHUT["eos"], state="replaced")])
    assert legacy_withdrawals(plan, 2)["config.neighbor[1].shutdown"] == REPLACED_REASON
    assert plan.problems == []
    assert [item.kind for item in about(plan, "10.0.0.2")] == [bgp.NEIGHBOR_ACTIVATED]
    assert entry_coverage(plan, 2, "config.neighbor[1]") == {
        "config.neighbor[1].neighbor_address": ("verified", None),
        "config.neighbor[1].shutdown": ("unclaimed", REPLACED_REASON)}


@pytest.mark.parametrize("vendor", ["ios", "eos"])
@pytest.mark.parametrize("shut_first", [False, True], ids=["remote-as-first", "shutdown-first"])
def test_a_remote_as_from_another_task_keeps_both_rows(callback, vendor, shut_first):  # noqa: F811
    tasks = [global_task(vendor, NAMED_2), global_task(vendor, SHUT[vendor])]
    plan = plan_of(callback, tasks[::-1] if shut_first else tasks)
    session = next(item for item in plan.obligations if item.kind == bgp.SESSION_ADMIN_DOWN)
    assert dict(session.expected) == {"remote_as": 65002}
    assert [(row.field, row.expected) for row in session.rows] == [
        ("remote_as", c.Equals(65002)), ("state", c.Equals("Idle (Admin)"))]
    # The remote AS row keeps the missing-row text; the state row of such a claim never carries it.
    assert session.rows[0].missing_detail == MISSING.format(peer="10.0.0.2", device=HOSTS[vendor][0])
    assert session.rows[1].missing_detail is None


def test_a_shutdown_only_task_and_a_remote_as_task_in_another_family_cell_compose_one_claim_set(callback):  # noqa: F811
    v6 = af_args({"peer": "10.0.0.2", "activate": True})
    v6["config"]["address_family"][0]["afi"] = "ipv6"
    plan = plan_of(callback, [global_task("eos", NAMED_2), ("eos-01", EOS_AF, v6), global_task("eos", SHUT["eos"])])
    assert plan.problems == []
    found = [(item.kind, item.cell.to_dict()["afi"], dict(item.expected)) for item in about(plan, "10.0.0.2")]
    assert found == [(bgp.NEIGHBOR_CONFIGURED, "ipv4", {"remote_as": 65002}),
                     (bgp.SESSION_ADMIN_DOWN, "ipv4", {"remote_as": 65002}),
                     (bgp.NEIGHBOR_ACTIVATED, "ipv6", {})]
    assert len({item.obligation_id for item in plan.obligations}) == len(plan.obligations)
    # Without the remote AS task the shutdown claim stands alone in its own cell.
    alone = plan_of(callback, [("eos-01", EOS_AF, v6), global_task("eos", SHUT["eos"])])
    assert [(item.kind, item.cell.to_dict()["afi"], dict(item.expected)) for item in about(alone, "10.0.0.2")] == [
        (bgp.SESSION_ADMIN_DOWN, "ipv4", {}), (bgp.NEIGHBOR_ACTIVATED, "ipv6", {})]


def test_the_rows_of_a_session_claim_without_a_remote_as():
    for kind, value, temporal, code in ((bgp.SESSION_ADMIN_DOWN, "Idle (Admin)", "samples", "STATE_MISMATCH"),
                                        (bgp.SESSION_ESTABLISHED, "Established", "stable", "CONVERGENCE_TIMEOUT")):
        bare = bgp._make("ios-01", kind, "10.0.0.2", {}, bgp.CELL)
        full = bgp._make("ios-01", kind, "10.0.0.2", {"remote_as": 65002}, bgp.CELL)
        (row,) = bare.rows
        assert (row.field, row.expected, row.temporal, row.failure_code) == ("state", c.Equals(value), temporal, code)
        assert row.missing_code == "STATE_MISMATCH"
        # Apart from the moved missing-row text, the state row is the one a remote AS claim carries.
        assert replace_missing(row) == full.rows[1]
        assert [item.field for item in full.rows] == ["remote_as", "state"]
        assert "65002" not in json.dumps(bare.to_dict())


def replace_missing(row):
    from dataclasses import replace

    return replace(row, missing_detail=None, missing_code=row.failure_code)


# End to end on committed captures, through seal, decide and enforce.
IOS_IDLE = (FIXTURES / "ios_bgp_summary_idle.txt").read_text()
IOS_UP = (FIXTURES / "ios_bgp_summary_established.txt").read_text()
EOS_ADMIN = (FIXTURES / "eos_bgp_summary_admin_down.json").read_text()


def ios_summary(text):
    from ansible_collections.converg.verify.plugins.plugin_utils import bindings

    return {bindings.read_for("cisco.ios.ios", "bgp.summary", bgp.CELL).command_for({}, bgp.CELL): text}


def eos_summary(text):
    from ansible_collections.converg.verify.plugins.plugin_utils import bindings

    return {bindings.read_for("arista.eos.eos", "bgp.summary", bgp.CELL).command_for({}, bgp.CELL): text}


def ios_config(text):
    from ansible_collections.converg.verify.plugins.plugin_utils import bindings

    return {bindings.read_for("cisco.ios.ios", bgp.CONFIG_READ, bgp.CELL).command: text}


CASES = {
    # SYNTHETIC: the committed IOS capture shows 10.100.0.2 Idle; only its state word is
    # changed to the IOS shutdown word, as test_shutdown.py does.
    "ios-shut": ("ios", "10.100.0.2", True, ios_summary(IOS_IDLE.replace("never    Idle", "never    Idle (Admin)")),
                 "PASS"),
    "ios-established": ("ios", "10.100.0.2", True, ios_summary(IOS_UP), "FAIL"),
    "ios-no-row": ("ios", "10.100.0.9", True, ios_summary(IOS_UP), "FAIL"),
    # The configuration read shows no shutdown line for the neighbor.
    "ios-enabled-established": ("ios", "10.100.0.2", False, {
        **ios_summary(IOS_UP), **ios_config((FIXTURES / "ios_running_bgp_established.txt").read_text()),
        **bgp_detail.no_timer()}, "PASS"),
    "eos-shut": ("eos", "10.100.253.1", True, eos_summary(EOS_ADMIN), "PASS"),
    "eos-established": ("eos", "10.100.255.1", True, eos_summary(EOS_ADMIN), "FAIL"),
    "eos-no-row": ("eos", "10.100.253.9", True, eos_summary(EOS_ADMIN), "FAIL"),
}
# The remote AS each capture shows for the peers; the run never names it.
REMOTE = {"ios": "65002", "eos": "65001"}
TAIL = ("preservation disabled; not covered: deletions, other cells, other devices; "
        "0 unclaimed tasks, 0 unclaimed leaves on 0 devices")
SCOPE = "for transcript intent in ipv4 unicast (default vrf) on 1 device"
SHUT_TEXT = ("STATE_MISMATCH: neighbor {peer} lacks administrative shutdown evidence; non-establishment alone "
             "cannot distinguish shutdown from connection failure; observed state: \"Established\"; "
             f"scope: 1/2 obligations proven {SCOPE} (evidence: read); {TAIL}")
NO_ROW_TEXT = ("STATE_MISMATCH: " + MISSING + f"; scope: 1/2 obligations proven {SCOPE} (evidence: read); {TAIL}")
MET = "2 obligations met on 1 device; scope: 2/2 obligations proven " + SCOPE + " (evidence: {evidence}); " + TAIL
SUMMARIES = {
    "ios-shut": MET.format(evidence="read, sampled reads"),
    "ios-established": SHUT_TEXT.format(peer="10.100.0.2"),
    "ios-no-row": NO_ROW_TEXT.format(peer="10.100.0.9", device="ios-01"),
    "ios-enabled-established": MET.replace("2/2", "3/3").replace("2 obligations met", "3 obligations met").format(
        evidence="certified interval, read"),
    "eos-shut": MET.format(evidence="read, sampled reads"),
    "eos-established": SHUT_TEXT.format(peer="10.100.255.1"),
    "eos-no-row": NO_ROW_TEXT.format(peer="10.100.253.9", device="eos-01"),
}


@pytest.mark.parametrize("case", sorted(CASES))
def test_a_shutdown_only_task_end_to_end(callback, tmp_path, monkeypatch, case):  # noqa: F811
    vendor, peer, shutdown, captures, status = CASES[case]
    host, action_name, key = HOSTS[vendor]
    as_number = "65001" if vendor == "ios" else "65002"
    entry = {"neighbor_address": peer, "shutdown": {"set": shutdown} if vendor == "ios" else shutdown}
    args = {"config": {"as_number": as_number, key: [entry]}, "state": "merged"}
    (record,) = captured(callback, [(host, action_name, args)])
    plan = plan_for({**record, "host": host})
    session = plan.obligations[-1]
    assert session.kind == (bgp.SESSION_ADMIN_DOWN if shutdown else bgp.SESSION_ESTABLISHED)
    sealed, fragments, _ = observe(plan, captures)
    decision = deciding.reconcile(sealed, fragments)
    assert decision.status == status, decision.summary
    assert decision.summary == SUMMARIES[case]
    spool.close_run()
    try:
        (tmp_path / "decide").mkdir()
        run = decided_run(tmp_path / "decide", monkeypatch, sealed, fragments)
        verdict = spool.read_document(run, "verdict")
        assert (verdict["status"], verdict["summary"]) == (status, decision.summary)
        if status == "PASS":
            assert action(enforce_action, monkeypatch).run()["converg_status"] == "PASS"
            unclaimed = {(item["sequence"], item["path"]) for item in verdict["scope"]["unclaimed"]}
            assert (1, f"config.{key}[0].{SHUTDOWN_LEAF[vendor]}") not in unclaimed
        else:
            from ansible.errors import AnsibleError

            with pytest.raises(AnsibleError):
                action(enforce_action, monkeypatch).run()
        # The run never names a remote AS, so neither the claim nor any sentence converg writes
        # states one. The observed summary row keeps the remote AS the device reported.
        claim = sealed["obligations"][-1]
        guards = DETAIL_GUARDS if vendor == "ios" and not shutdown else []
        assert claim["expected"] == ({"graceful_timer": "none"} if guards else {})
        assert [row["field"] for row in claim["rows"]] == [*guards, "state"]
        texts = [row[name] for row in claim["rows"] for name in ("detail", "missing_detail", "human_read")]
        texts += [verdict["summary"], decision.summary]
        assert all(re.search(rf"\b{REMOTE[vendor]}\b", text) is None for text in texts), texts
        if status == "PASS":
            (row,) = [item for item in sealed["coverage"]
                      if (item["sequence"], item["path"]) == (1, f"config.{key}[0].{SHUTDOWN_LEAF[vendor]}")]
            assert (row["disposition"], row["reason"]) == ("verified", None)
    finally:
        spool.close_run()


def test_the_seal_action_seals_a_shutdown_only_task(tmp_path, monkeypatch):
    from types import SimpleNamespace

    from ansible.plugins.action import ActionBase
    from ansible_collections.converg.verify.plugins.action import seal
    from test_seal_logic import HOSTVARS, bgp_task

    task = bgp_task(1, "ios-01", "10.100.0.2", "65002", "65001")
    from ansible_collections.converg.verify.plugins.plugin_utils import adapters
    task["fields"] = adapters.for_action(task["action"]).extract({
        "state": "merged", "config": {"as_number": "65001", "neighbors": [
            {"neighbor_address": "10.100.0.2", "shutdown": {"set": True}}]}})
    run = spool.open_run(base_dir=tmp_path / "spool")
    try:
        spool.append_task(run, task)
        monkeypatch.setattr(ActionBase, "run", lambda *a, **kw: {})
        sealer = object.__new__(seal.ActionModule)
        sealer._task = SimpleNamespace(args={})
        assert sealer.run(task_vars={"hostvars": HOSTVARS})["converg_devices"] == ["ios-01"]
        stored = spool.read_document(run, "plan")
        assert stored["problems"] == []
        assert [(item["kind"], item["expected"]) for item in stored["obligations"]] == [
            (bgp.PROCESS_PRESENT, {"local_as": 65001}), (bgp.SESSION_ADMIN_DOWN, {})]
        assert {(item["path"], item["disposition"]) for item in stored["coverage"]} == {
            (None, "verified"), ("config.as_number", "verified"), ("config.neighbors[0].neighbor_address", "verified"),
            ("config.neighbors[0].shutdown.set", "verified"), ("state", "verified")}
    finally:
        spool.close_run()


# The IOS configuration read on a device that holds a graceful line.
GRACEFUL_CONFIG = (FIXTURES / "bgp_config" / "ios_shutdown_graceful.txt").read_text()



def test_a_replaced_run_reads_a_configuration_that_holds_a_graceful_line(callback):  # noqa: F811
    # The run shuts 10.100.0.2 down gracefully and then rewrites the block naming it again.
    # The module sends nothing for the graceful line, so the device keeps it. The read keeps
    # the neighbor's key, so the unnamed-neighbor claim is decided and the run passes.
    host, action_name, key = HOSTS["ios"]
    graceful = {"neighbor_address": "10.100.0.2", "remote_as": "65002", "shutdown": {"set": True, "graceful": 600}}
    named = {"neighbor_address": "10.100.0.2", "remote_as": "65002"}
    records = captured(callback, [
        (host, action_name, {"config": {"as_number": "65001", key: [graceful]}, "state": "merged"}),
        (host, action_name, {"config": {"as_number": "65001", key: [named]}, "state": "replaced"})])
    plan = plan_for(*({**record, "host": host} for record in records))
    assert [item.kind for item in plan.obligations] == [
        bgp.NEIGHBOR_UNNAMED_ABSENT, bgp.PROCESS_PRESENT, bgp.NEIGHBOR_CONFIGURED]
    sealed, fragments, observations = observe(plan, {**ios_config(GRACEFUL_CONFIG), **ios_summary(IOS_UP)})
    (config,) = [item for item in observations if item.rounds and "vrfs" in item.rounds[-1].value]
    assert config.error is None
    assert config.rounds[-1].value["vrfs"]["default"]["neighbors"]["10.100.0.2"]["shutdown_graceful"] is True
    decision = deciding.reconcile(sealed, fragments)
    assert decision.status == "PASS", decision.summary
    absent = next(item for item in decision.findings if item.obligation_id == plan.obligations[0].obligation_id)
    assert "no unnamed neighbor is configured" in absent.detail


# An IOS `shutdown.set: false` sends nothing for a graceful line the module cannot read, and the
# session can stay Established until the line's timer ends. Its leaf is verified only with a
# configuration claim that the neighbor holds no shutdown line of any form.
GRACEFUL_600 = {"neighbor_address": "10.0.0.2", "shutdown": {"set": True, "graceful": 600}}


def no_shutdown_line(plan, peer="10.0.0.2"):
    return [item for item in plan.obligations if item.kind == bgp.NEIGHBOR_NO_SHUTDOWN_LINE and item.peer == peer]


def test_the_row_of_the_no_shutdown_line_claim():
    claim = bgp._make("ios-01", bgp.NEIGHBOR_NO_SHUTDOWN_LINE, "10.0.0.2", {}, bgp.CELL)
    (row,) = claim.rows
    assert (row.subject, row.field, row.expected, row.polarity, row.temporal) == (
        claim.subject, "shutdown_line", c.Equals("none"), c.Polarity.ASSERTED, "point")
    assert row.human_read == f"{bgp.CONFIG_READ} / shutdown_line"
    assert row.detail == ("neighbor 10.0.0.2 holds a shutdown line in the running configuration on ios-01; "
                          "a graceful one takes the session down when its timer ends")
    assert row.missing_detail == "neighbor 10.0.0.2 is not configured in VRF default"
    (kind,) = [item for item in bgp.KINDS if item.name == bgp.NEIGHBOR_NO_SHUTDOWN_LINE]
    assert kind.reads == (bgp.CONFIG_READ,)


@pytest.mark.parametrize("entries", [[OPEN["ios"]], [{**OPEN["ios"], "remote_as": "65002"}], [PLAIN, OPEN["ios"]],
                                     [{**OPEN["ios"], "shutdown": {"set": False, "graceful": 600}}]],
                         ids=["alone", "with-remote-as", "beside-a-plain-neighbor", "false-with-graceful"])
def test_an_ios_shutdown_false_also_claims_no_shutdown_line(callback, entries):  # noqa: F811
    records = captured(callback, [global_task("ios", *entries)])
    plan = planning.build_plan(records, HOSTVARS)
    assert plan.problems == []
    (line,) = no_shutdown_line(plan)
    # A configuration claim, so it precedes the process and session claims of its cell.
    assert plan.obligations.index(line) < min(
        plan.obligations.index(item) for item in plan.obligations if item.kind != bgp.NEIGHBOR_UNNAMED_ABSENT
        and item is not line)
    assert [item.kind for item in about(plan, "10.0.0.2")][-1] == bgp.SESSION_ESTABLISHED
    assert bgp.CONFIG_READ in {read.read_id for read in plan.reads}
    if entries[:-1]:
        without = planning.build_plan(captured(callback, [global_task("ios", *entries[:-1])]), HOSTVARS)
        assert without_peer(plan, "10.0.0.2") == obligations(without)
    prefix = f"config.neighbors[{len(entries) - 1}]"
    assert entry_coverage(plan, 1, prefix)[f"{prefix}.shutdown.set"] == ("verified", None)
    assert verified_rows.violations(plan, records) == []


def test_an_eos_shutdown_false_is_unchanged(callback):  # noqa: F811
    # The EOS module writes and reads back only `neighbor X shutdown`, which takes the session to
    # Idle (Admin) at once, so the session read sees any shutdown that remains.
    records = captured(callback, [global_task("eos", PLAIN, OPEN["eos"])])
    plan = planning.build_plan(records, HOSTVARS)
    assert no_shutdown_line(plan) == []
    assert bgp.CONFIG_READ not in {read.read_id for read in plan.reads}
    assert [item.kind for item in about(plan, "10.0.0.2")] == [bgp.SESSION_ESTABLISHED]
    assert verified_rows.violations(plan, records) == []


REMOTE_ONLY = {"neighbor_address": "10.0.0.2", "remote_as": "65002"}
# Each run of IOS tasks for 10.0.0.2, and whether the plan claims no shutdown line for it.
SEQUENCES = {
    "false": ([OPEN["ios"]], "merged", True),
    "remote-as-only": ([REMOTE_ONLY], "merged", False),
    "false-then-true": ([OPEN["ios"], SHUT["ios"]], "merged", False),
    "true-then-false": ([SHUT["ios"], OPEN["ios"]], "merged", True),
    "false-then-remote-as": ([OPEN["ios"], REMOTE_ONLY], "merged", True),
    "false-then-replaced-remote-as": ([OPEN["ios"], REMOTE_ONLY], "replaced", False),
    "false-then-graceful": ([OPEN["ios"], GRACEFUL_600], "merged", False),
}


@pytest.mark.parametrize("case", sorted(SEQUENCES))
def test_the_no_shutdown_line_claim_follows_the_final_shutdown_setting(callback, case):  # noqa: F811
    entries, last_state, claimed = SEQUENCES[case]
    tasks = [global_task("ios", entry) for entry in entries[:-1]] + [global_task("ios", entries[-1], state=last_state)]
    records = captured(callback, tasks)
    plan = planning.build_plan(records, HOSTVARS)
    assert plan.problems == []
    assert len(no_shutdown_line(plan)) == (1 if claimed else 0)
    assert verified_rows.violations(plan, records) == []


@pytest.mark.parametrize(("config", "status"), [("ios_running_bgp_established.txt", "PASS"),
                                                ("bgp_config/ios_shutdown_graceful.txt", "FAIL")],
                         ids=["no-shutdown-line", "graceful-line"])
def test_an_ios_shutdown_false_fails_while_a_graceful_line_remains(callback, config, status):  # noqa: F811
    # The device holds `neighbor 10.100.0.2 shutdown graceful 600` from before the run, and the
    # session is still Established. Before this claim the run passed.
    host, action_name, key = HOSTS["ios"]
    entry = {"neighbor_address": "10.100.0.2", "remote_as": "65002", "shutdown": {"set": False}}
    (record,) = captured(callback, [(host, action_name, {"config": {"as_number": "65001", key: [entry]},
                                                         "state": "merged"})])
    plan = plan_for({**record, "host": host})
    sealed, fragments, _ = observe(plan, {**ios_config((FIXTURES / config).read_text()), **ios_summary(IOS_UP),
                                          **bgp_detail.no_timer()})
    decision = deciding.reconcile(sealed, fragments)
    assert decision.status == status, decision.summary
    (line,) = no_shutdown_line(plan, "10.100.0.2")
    result = next(item for item in decision.findings if item.obligation_id == line.obligation_id)
    session = next(item for item in decision.findings if item.obligation_id == plan.obligations[-1].obligation_id)
    assert plan.obligations[-1].kind == bgp.SESSION_ESTABLISHED and session.status == "met"
    assert result.status == ("met" if status == "PASS" else "failed")
    if status == "FAIL":
        assert "STATE_MISMATCH" in decision.codes
        assert result.detail == ("neighbor 10.100.0.2 holds a shutdown line in the running configuration on ios-01; "
                                 "a graceful one takes the session down when its timer ends; "
                                 'observed shutdown_line: "graceful"')


# SYNTHETIC: the shape of a fault found by reading the parser. A merged task clears 10.0.0.2, the
# summary shows it Established, and the configuration prints its own shutdown line inside an
# address family, which the installed cisco.ios 11.4.2 bgp_address_family template can write.
# converg does not know how IOS applies a family line to the session, so the no-shutdown-line claim
# cannot be decided and the run cannot PASS. Before this rule the line read as no line and the run
# passed. A line in a VRF family is in another cell, outside the IOS claim.
FAMILY_TEXT = ("neighbor 10.0.0.2 holds a shutdown line inside an address family in the running "
               "configuration; converg does not yet know how IOS applies it to the session")
REVIEW_FAMILY = ("router bgp 65001\n neighbor 10.0.0.2 remote-as 65002\n address-family ipv4\n"
                 "  neighbor 10.0.0.2 activate\n  neighbor 10.0.0.2 shutdown graceful 600\n exit-address-family\n")
NO_FAMILY_LINE = REVIEW_FAMILY.replace("  neighbor 10.0.0.2 shutdown graceful 600\n", "")
FAMILY_LINES = {
    "graceful-after-activate": (REVIEW_FAMILY, False),
    "plain-after-activate": (REVIEW_FAMILY.replace(" shutdown graceful 600", " shutdown"), False),
    "graceful-before-activate": (REVIEW_FAMILY.replace(
        "  neighbor 10.0.0.2 activate\n  neighbor 10.0.0.2 shutdown graceful 600\n",
        "  neighbor 10.0.0.2 shutdown graceful 600\n  neighbor 10.0.0.2 activate\n"), False),
    "plain-before-activate": (REVIEW_FAMILY.replace(
        "  neighbor 10.0.0.2 activate\n  neighbor 10.0.0.2 shutdown graceful 600\n",
        "  neighbor 10.0.0.2 shutdown\n  neighbor 10.0.0.2 activate\n"), False),
    "member-in-family": (REVIEW_FAMILY.replace(" address-family ipv4\n", " neighbor PG peer-group\n address-family ipv4\n"
                                               "  neighbor 10.0.0.2 peer-group PG\n"), False),
    "another-family": (NO_FAMILY_LINE + " address-family ipv4 multicast\n  neighbor 10.0.0.2 shutdown graceful 600\n"
                       " exit-address-family\n", False),
    "no-line": (NO_FAMILY_LINE, True),
    "another-vrf": (NO_FAMILY_LINE + " address-family ipv4 vrf RED\n  neighbor 10.0.0.2 remote-as 65002\n"
                    "  neighbor 10.0.0.2 activate\n  neighbor 10.0.0.2 shutdown graceful 600\n exit-address-family\n",
                    True),
}


@pytest.mark.parametrize("case", sorted(FAMILY_LINES))
def test_an_ios_shutdown_false_cannot_pass_while_a_family_holds_a_shutdown_line(callback, case):  # noqa: F811
    config, passes = FAMILY_LINES[case]
    host, action_name, key = HOSTS["ios"]
    entry = {"neighbor_address": "10.0.0.2", "shutdown": {"set": False}}
    (record,) = captured(callback, [(host, action_name, {"config": {"as_number": "65001", key: [entry]},
                                                         "state": "merged"})])
    plan = plan_for({**record, "host": host})
    (line,) = no_shutdown_line(plan)
    assert plan.obligations[-1].kind == bgp.SESSION_ESTABLISHED
    summary = IOS_UP.replace("10.100.0.2      ", "10.0.0.2        ")
    assert summary != IOS_UP
    # The detail is a complete record with no timer: a readable detail never clears an unreadable line.
    sealed, fragments, _ = observe(plan, {**ios_config(config), **ios_summary(summary), **bgp_detail.no_timer("10.0.0.2")})
    decision = deciding.reconcile(sealed, fragments)
    result = next(item for item in decision.findings if item.obligation_id == line.obligation_id)
    session = next(item for item in decision.findings if item.obligation_id == plan.obligations[-1].obligation_id)
    # The session is Established, as it stays during a graceful interval.
    assert session.status == "met"
    if passes:
        assert decision.status == "PASS", decision.summary
        assert result.status == "met"
        return
    assert decision.status == "FAIL" and "EVIDENCE_UNAVAILABLE" in decision.codes
    assert (result.status, result.code) == ("failed", "EVIDENCE_UNAVAILABLE")
    assert FAMILY_TEXT in result.detail, result.detail
    assert FAMILY_TEXT in decision.summary
    assert "PG" not in decision.summary

# SYNTHETIC: the committed IOS capture with 10.100.0.2 moved into a peer group PG. The group holds
# the remote AS and, in three cases, a shutdown line or not. converg does not yet know whether IOS
# applies a group's shutdown line to a member, or whether a member's own clear overrides it, so the
# no-shutdown-line claim cannot be decided while the group holds one, and the run cannot PASS.
ESTABLISHED_CONFIG = (FIXTURES / "ios_running_bgp_established.txt").read_text()


def grouped(group_line, member_group="PG"):
    lines = [" neighbor PG peer-group", " neighbor PG remote-as 65002", " neighbor OTHER peer-group"]
    lines += [f" neighbor PG {group_line}"] if group_line else []
    lines += [f" neighbor 10.100.0.2 peer-group {member_group}"]
    raw = ESTABLISHED_CONFIG.replace(" neighbor 10.100.0.2 remote-as 65002\n", "".join(f"{line}\n" for line in lines))
    assert raw != ESTABLISHED_CONFIG
    return raw


INHERITED = ("the peer group of neighbor 10.100.0.2 holds a shutdown line in the running configuration, "
             "which the neighbor may inherit; converg does not yet know whether it does")
GROUPED = {
    "group-graceful": (grouped("shutdown graceful 600"), False),
    "group-plain": (grouped("shutdown"), False),
    "group-without-line": (grouped(None), True),
    "other-group-has-the-line": (grouped(None).replace(
        " neighbor OTHER peer-group\n", " neighbor OTHER peer-group\n neighbor OTHER shutdown graceful 600\n"), True),
}


@pytest.mark.parametrize("case", sorted(GROUPED))
def test_a_member_whose_group_holds_a_shutdown_line_cannot_pass_on_its_clear(callback, case):  # noqa: F811
    config, passes = GROUPED[case]
    host, action_name, key = HOSTS["ios"]
    entry = {"neighbor_address": "10.100.0.2", "shutdown": {"set": False}}
    (record,) = captured(callback, [(host, action_name, {"config": {"as_number": "65001", key: [entry]},
                                                         "state": "merged"})])
    plan = plan_for({**record, "host": host})
    (line,) = no_shutdown_line(plan, "10.100.0.2")
    assert plan.obligations[-1].kind == bgp.SESSION_ESTABLISHED
    # The detail is a complete record with no timer: a readable detail never clears an unreadable line.
    sealed, fragments, _ = observe(plan, {**ios_config(config), **ios_summary(IOS_UP), **bgp_detail.no_timer()})
    decision = deciding.reconcile(sealed, fragments)
    result = next(item for item in decision.findings if item.obligation_id == line.obligation_id)
    session = next(item for item in decision.findings if item.obligation_id == plan.obligations[-1].obligation_id)
    assert session.status == "met"
    if passes:
        assert decision.status == "PASS", decision.summary
        assert result.status == "met"
        assert "peer group" not in decision.summary
        return
    assert decision.status == "FAIL" and "EVIDENCE_UNAVAILABLE" in decision.codes
    assert (result.status, result.code) == ("failed", "EVIDENCE_UNAVAILABLE")
    assert INHERITED in result.detail, result.detail
    assert INHERITED in decision.summary
    assert "PG" not in decision.summary and "PG" not in result.detail


# SYNTHETIC: a template shape the parser used to accept with the template skipped. The template
# holds a graceful shutdown line the neighbor inherits, and the session is still Established. The
# read now refuses every template construct, so the run cannot PASS on the neighbor's clear.
TEMPLATE_CONFIG = ("router bgp 65001\n template peer-session PS\n  shutdown graceful 600\n exit\n"
                   " neighbor 10.0.0.2 remote-as 65002\n neighbor 10.0.0.2 inherit peer-session PS\n"
                   " address-family ipv4\n  neighbor 10.0.0.2 activate\n exit-address-family\n")


@pytest.mark.parametrize("config", [TEMPLATE_CONFIG, TEMPLATE_CONFIG.replace(" exit\n", " exit-peer-session\n")],
                         ids=["exit", "footer"])
def test_an_ios_shutdown_false_cannot_pass_through_a_peer_template(callback, config):  # noqa: F811
    host, action_name, key = HOSTS["ios"]
    entry = {"neighbor_address": "10.0.0.2", "shutdown": {"set": False}}
    (record,) = captured(callback, [(host, action_name, {"config": {"as_number": "65001", key: [entry]},
                                                         "state": "merged"})])
    plan = plan_for({**record, "host": host})
    (line,) = no_shutdown_line(plan)
    summary = IOS_UP.replace("10.100.0.2      ", "10.0.0.2        ")
    sealed, fragments, _ = observe(plan, {**ios_config(config), **ios_summary(summary), **bgp_detail.no_timer("10.0.0.2")})
    decision = deciding.reconcile(sealed, fragments)
    result = next(item for item in decision.findings if item.obligation_id == line.obligation_id)
    assert decision.status == "FAIL" and "EVIDENCE_UNAVAILABLE" in decision.codes, decision.summary
    assert (result.status, result.code) == ("failed", "EVIDENCE_UNAVAILABLE")
    assert bgp.TEMPLATE_DETAIL in result.detail and bgp.TEMPLATE_DETAIL in decision.summary, decision.summary
    assert "PS" not in decision.summary
