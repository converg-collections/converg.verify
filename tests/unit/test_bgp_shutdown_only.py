"""A BGP neighbor entry that names a shutdown setting and no remote AS is verified.

The claim reads the same summary state row that proves a shut neighbor today. It has no
remote AS row and states no remote AS. Under `replaced` the module strips the neighbor's
remote AS, so the result depends on what the device held before, and converg claims
nothing about the neighbor. Each case compares the plan with and without the entry.
"""
import json
import re

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
from ansible_collections.converg.verify.plugins.plugin_utils import deciding, spool
from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp
from test_bgp_peer_groups import (
    EOS_AF,
    HOSTS,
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


def only_state_row(obligation, value, temporal):
    (row,) = obligation.rows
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
    assert [(item.kind, item.peer, dict(item.expected)) for item in plan.obligations] == [
        (bgp.PROCESS_PRESENT, "", {"local_as": int(global_task(vendor)[2]["config"]["as_number"])}),
        (kind, "10.0.0.2", {})]
    session = plan.obligations[1]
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
    (session,) = about(with_entry, "10.0.0.2")
    assert (session.kind, dict(session.expected)) == (bgp.SESSION_ESTABLISHED, {})
    only_state_row(session, "Established", "stable")
    assert without_peer(with_entry, "10.0.0.2") == obligations(without)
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


CASES = {
    # SYNTHETIC: the committed IOS capture shows 10.100.0.2 Idle; only its state word is
    # changed to the IOS shutdown word, as test_shutdown.py does.
    "ios-shut": ("ios", "10.100.0.2", True, ios_summary(IOS_IDLE.replace("never    Idle", "never    Idle (Admin)")),
                 "PASS"),
    "ios-established": ("ios", "10.100.0.2", True, ios_summary(IOS_UP), "FAIL"),
    "ios-no-row": ("ios", "10.100.0.9", True, ios_summary(IOS_UP), "FAIL"),
    "ios-enabled-established": ("ios", "10.100.0.2", False, ios_summary(IOS_UP), "PASS"),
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
    "ios-enabled-established": MET.format(evidence="certified interval, read"),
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
        assert claim["expected"] == {} and [row["field"] for row in claim["rows"]] == ["state"]
        texts = [claim["rows"][0][name] for name in ("detail", "missing_detail", "human_read")]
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
    neighbor = task["fields"]["neighbors"][0]
    neighbor.pop("remote_as")
    neighbor["shutdown"] = {"set": True}
    task["fields"]["shape"] = ["config.as_number", "config.neighbors[].neighbor_address",
                               "config.neighbors[].shutdown.set", "state"]
    task["fields"]["leaf_paths"] = ["config.as_number", "config.neighbors[0].neighbor_address",
                                    "config.neighbors[0].shutdown.set", "state"]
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
