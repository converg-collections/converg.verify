"""No BGP coverage row says `verified` unless an obligation of the plan supports it.

Each case builds the plan through the real capture callback, runs the test-side checker
(verified_rows.py) on it, and checks the labels directly. Where an entry is the point of the
case, the plan is compared with the plan without that entry: everything else stays the same.
"""
import pytest
import vendor_shapes
import verified_rows
from ansible_collections.converg.verify.plugins.plugin_utils import deciding, planning
from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp
from test_bgp_peer_groups import (
    EOS_AF,
    GROUP_REASON,
    HOSTS,
    HOSTVARS,
    MEMBER,
    MEMBER_REASON,
    NAMED_2,
    PLAIN,
    af_args,
    assert_no_verified_row_without_a_claim,
    captured,
    entry_coverage,
    global_task,
    intents,
    legacy_withdrawals,
    obligations,
    outside,
    reads,
    task_rows,
)
from test_capture_arguments import callback  # noqa: F401

SCOPE = "no_subject_in_scope"
NO_ACTIVATION = "activation_not_named"
NOT_ACTIVATED = "not_activated_in_family"
SUPERSEDED = "superseded_by_later_task"
GRACEFUL = "graceful_shutdown"
ACT8 = {"peer": "10.0.0.8", "activate": True}
WEIGHT2 = {"peer": "10.0.0.2", "weight": 50}
SHUT = {"ios": {"shutdown": {"set": True}}, "eos": {"shutdown": True}}
OPEN = {"ios": {"shutdown": {"set": False}}, "eos": {"shutdown": False}}
LEAF = {"ios": "shutdown.set", "eos": "shutdown"}


def built(cb, items):
    records = captured(cb, items)
    return records, planning.build_plan(records, HOSTVARS)


def checked(cb, items):
    """The plan of these tasks; the checker finds no verified row without support in it."""
    records, plan = built(cb, items)
    assert plan.problems == []
    assert verified_rows.violations(plan, records) == []
    assert_no_verified_row_without_a_claim(plan, {}, None)
    return plan


def same_claims(plan, other):
    assert obligations(plan) == obligations(other)
    assert reads(plan) == reads(other)


def families(*entries, state="merged"):
    """Address family arguments with several families, checked against the installed argument spec."""
    args = {"config": {"as_number": "65002", "address_family": [dict(item) for item in entries]}, "state": state}
    vendor_shapes.eos_af_args(args)
    return args


def eos_vrfs(*vrfs, neighbors=()):
    return global_task("eos", *neighbors, vrfs=[dict(item) for item in vrfs])


def ios(*neighbors, state="merged"):
    return global_task("ios", *neighbors, state=state)


def peer2(setting):
    """Neighbor 10.0.0.2 with a shutdown setting and no remote AS."""
    return {"neighbor_address": "10.0.0.2", **setting}


# R1: an address family entry without activate, on an address a global task makes a member.
@pytest.mark.parametrize("member_first", [False, True], ids=["family-first", "member-first"])
def test_an_entry_without_activate_on_a_member_address_is_not_verified(callback, member_first):  # noqa: F811
    member = global_task("eos", MEMBER)

    def run(*entries):
        family = ("eos-01", EOS_AF, af_args(*entries))
        return [member, family] if member_first else [family, member]

    plan = checked(callback, run(ACT8, WEIGHT2))
    without = checked(callback, run(ACT8))
    sequence, prefix = (2 if member_first else 1), "config.address_family[0].neighbor[1]"
    assert entry_coverage(plan, sequence, prefix) == {
        f"{prefix}.peer": ("unclaimed", MEMBER_REASON), f"{prefix}.weight": ("unclaimed", "no_admission_for_leaf")}
    same_claims(plan, without)
    assert intents(plan) == intents(without)
    assert outside(plan, {sequence: (prefix,)}) == outside(without, {})


# R1b: the same entry with no other task naming the address.
def test_an_entry_without_activate_claims_nothing_and_says_why(callback):  # noqa: F811
    plan = checked(callback, [("eos-01", EOS_AF, af_args(ACT8, WEIGHT2))])
    without = checked(callback, [("eos-01", EOS_AF, af_args(ACT8))])
    prefix = "config.address_family[0].neighbor[1]"
    assert legacy_withdrawals(plan, 1)[f"{prefix}.peer"] == NO_ACTIVATION
    assert entry_coverage(plan, 1, prefix) == {
        f"{prefix}.peer": ("unclaimed", NO_ACTIVATION), f"{prefix}.weight": ("unclaimed", "no_admission_for_leaf")}
    same_claims(plan, without)
    assert outside(plan, {1: (prefix,)}) == outside(without, {})
    # An entry without activate, alone in its task, leaves the task with no claim.
    alone = checked(callback, [global_task("ios", PLAIN), ("eos-01", EOS_AF, af_args(WEIGHT2))])
    assert set(task_rows(alone, 2).values()) == {("unclaimed", SCOPE)}


@pytest.mark.parametrize("cover", ["remote-as", "activation"])
def test_an_entry_without_activate_cannot_borrow_another_claim_for_the_peer(callback, cover):  # noqa: F811
    other = (global_task("eos", NAMED_2) if cover == "remote-as"
             else ("eos-01", EOS_AF, af_args({"peer": "10.0.0.2", "activate": True})))
    plan = checked(callback, [other, ("eos-01", EOS_AF, af_args(ACT8, WEIGHT2))])
    assert entry_coverage(plan, 2, "config.address_family[0].neighbor[1]")[
        "config.address_family[0].neighbor[1].peer"] == ("unclaimed", NO_ACTIVATION)
    kinds = {item.kind for item in plan.obligations if item.peer == "10.0.0.2" and item.cell == bgp.CELL}
    assert kinds == ({bgp.NEIGHBOR_CONFIGURED, bgp.SESSION_ESTABLISHED} if cover == "remote-as"
                     else {bgp.NEIGHBOR_ACTIVATED})


@pytest.mark.parametrize("cover", ["remote-as", "activation"])
def test_an_entry_without_activate_stays_verified_when_another_claim_names_the_peer(callback, cover):  # noqa: F811
    """Record the earlier hook's result independently of the current leaf label."""
    from ansible_collections.converg.verify.plugins.plugin_utils import adapters
    from ansible_collections.converg.verify.plugins.plugin_utils.records import CapturedTask

    other = (global_task("eos", NAMED_2) if cover == "remote-as"
             else ("eos-01", EOS_AF, af_args({"peer": "10.0.0.2", "activate": True})))
    records, plan = built(callback, [other, ("eos-01", EOS_AF, af_args(ACT8, WEIGHT2))])
    row = "config.address_family[0].neighbor[1].peer"
    task = CapturedTask.from_dict(planning._normalize(records[1]))
    withdrawals = adapters.for_action(EOS_AF).withdrawn_rows(task, plan.intents)
    assert row not in {path for sequence, path, _ in withdrawals if sequence == task.sequence}
    assert task_rows(plan, 2)[row] == ("unclaimed", NO_ACTIVATION)


# R2: a merged EOS task whose VRF entries carry no claim.
VRF_MEMBER = {"vrf": "BLUE", "neighbor": [{"neighbor_address": "10.1.0.2", "peer_group": "PGV"}]}


@pytest.mark.parametrize("vrf", [VRF_MEMBER, {"vrf": "BLUE", "neighbor": []}, {"vrf": "BLUE"}],
                         ids=["member-only", "empty", "bare"])
def test_a_merged_vrf_carrier_without_a_claim_is_not_verified(callback, vrf):  # noqa: F811
    plan = checked(callback, [global_task("ios", PLAIN), eos_vrfs(vrf)])
    ios_only = checked(callback, [global_task("ios", PLAIN)])
    same_claims(plan, ios_only)
    assert legacy_withdrawals(plan, 2)["config.as_number"] == SCOPE
    rows = task_rows(plan, 2)
    member = {path for path in rows if path and path.startswith("config.vrfs[0].neighbor[0].")}
    assert {path: rows[path] for path in rows if path not in member} == {
        None: ("unclaimed", SCOPE), "config.as_number": ("unclaimed", SCOPE),
        "config.vrfs[0].vrf": ("unclaimed", SCOPE), "state": ("unclaimed", SCOPE)}
    assert {rows[path] for path in member} <= {("unclaimed", MEMBER_REASON)}


def test_an_empty_vrf_beside_a_claimed_neighbor_is_not_verified(callback):  # noqa: F811
    plan = checked(callback, [eos_vrfs({"vrf": "BLUE", "neighbor": []}, neighbors=[PLAIN])])
    without = checked(callback, [global_task("eos", PLAIN)])
    same_claims(plan, without)
    assert legacy_withdrawals(plan, 1)["config.vrfs[0].vrf"] == SCOPE
    rows = task_rows(plan, 1)
    assert rows["config.vrfs[0].vrf"] == ("unclaimed", SCOPE)
    assert rows["state"] == ("unclaimed", SCOPE)
    assert {value for path, value in rows.items() if path not in {"config.vrfs[0].vrf", "state"}} == {("verified", None)}


def test_empty_vrfs_around_a_claimed_vrf_are_not_verified(callback):  # noqa: F811
    red = {"vrf": "RED", "neighbor": [{"neighbor_address": "10.1.0.9", "remote_as": "65019"}]}
    plan = checked(callback, [eos_vrfs({"vrf": "BLUE"}, red, {"vrf": "GREEN"})])
    rows = task_rows(plan, 1)
    assert (rows["config.vrfs[0].vrf"], rows["config.vrfs[1].vrf"], rows["config.vrfs[2].vrf"]) == (
        ("unclaimed", SCOPE), ("verified", None), ("unclaimed", SCOPE))


def test_an_empty_vrf_that_another_task_claims_stays_verified(callback):  # noqa: F811
    claimed = {"vrf": "BLUE", "neighbor": [{"neighbor_address": "10.1.0.9", "remote_as": "65019"}]}
    plan = checked(callback, [eos_vrfs(claimed), eos_vrfs({"vrf": "BLUE"}, neighbors=[PLAIN])])
    assert task_rows(plan, 2)["config.vrfs[0].vrf"] == ("verified", None)


def test_a_merged_vrf_carrier_keeps_its_as_when_a_process_claim_covers_its_cell(callback):  # noqa: F811
    plan = checked(callback, [global_task("eos", NAMED_2), eos_vrfs(VRF_MEMBER)])
    rows = task_rows(plan, 2)
    assert rows[None] == rows["config.as_number"] == ("verified", None)
    assert rows["state"] == ("unclaimed", SCOPE)
    assert rows["config.vrfs[0].vrf"] == ("unclaimed", SCOPE)


# R3: a family of an address family task whose entries supply no claim.
@pytest.mark.parametrize("second", [{"afi": "ipv6", "vrf": "BLUE", "neighbor": [{"peer": "PG6", "activate": True}]},
                                    {"afi": "ipv6", "neighbor": []}], ids=["group-only", "empty"])
def test_a_family_without_a_claim_has_no_verified_selector(callback, second):  # noqa: F811
    plan = checked(callback, [("eos-01", EOS_AF, families({"afi": "ipv4", "neighbor": [ACT8]}, second))])
    without = checked(callback, [("eos-01", EOS_AF, families({"afi": "ipv4", "neighbor": [ACT8]}))])
    same_claims(plan, without)
    rows = task_rows(plan, 1)
    selectors = {path for path in rows if path and path.startswith("config.address_family[1].")
                 and path.count(".") == 2}
    assert selectors and {rows[path] for path in selectors} == {("unclaimed", SCOPE)}
    group = {rows[path] for path in rows if path and path.startswith("config.address_family[1].neighbor[")}
    assert group <= {("unclaimed", GROUP_REASON)}
    assert {state for path, state in rows.items() if path is None or not path.startswith(
        "config.address_family[1].")} == {("verified", None)}


# R4: a shutdown setting on a neighbor the run deactivates in the family.
@pytest.mark.parametrize("deactivation_first", [True, False], ids=["deactivation-first", "shutdown-first"])
def test_a_deactivated_neighbor_with_a_remote_as_has_no_verified_shutdown(callback, deactivation_first):  # noqa: F811
    deactivation = ("eos-01", EOS_AF, af_args({"peer": "10.0.0.2", "activate": False}))

    def run(entry):
        tasks = [deactivation, global_task("eos", entry)]
        return tasks if deactivation_first else tasks[::-1]

    plan = checked(callback, run({**NAMED_2, "shutdown": True}))
    same_claims(plan, checked(callback, run(NAMED_2)))
    sequence = 2 if deactivation_first else 1
    assert [(item.kind, dict(item.expected)) for item in plan.obligations if item.peer == "10.0.0.2"] == [
        (bgp.NEIGHBOR_NOT_ACTIVATED, {"remote_as": 65002})]
    assert entry_coverage(plan, sequence, "config.neighbor[0]") == {
        "config.neighbor[0].neighbor_address": ("verified", None),
        "config.neighbor[0].remote_as": ("verified", None),
        "config.neighbor[0].shutdown": ("unclaimed", NOT_ACTIVATED)}


def test_an_activated_neighbor_with_a_remote_as_keeps_its_shutdown_verified(callback):  # noqa: F811
    activation = ("eos-01", EOS_AF, af_args({"peer": "10.0.0.2", "activate": True}))
    plan = checked(callback, [activation, global_task("eos", {**NAMED_2, "shutdown": True})])
    assert bgp.SESSION_ADMIN_DOWN in {item.kind for item in plan.obligations if item.peer == "10.0.0.2"}
    assert set(entry_coverage(plan, 2, "config.neighbor[0]").values()) == {("verified", None)}


# R5: a later rewrite retires an earlier shutdown-only neighbor.
@pytest.mark.parametrize("vendor", ["ios", "eos"])
def test_a_neighbor_a_later_rewrite_retires_is_superseded(callback, vendor):  # noqa: F811
    key = HOSTS[vendor][2]
    plan = checked(callback, [global_task(vendor, peer2(SHUT[vendor])),
                              global_task(vendor, PLAIN, state="replaced")])
    without = checked(callback, [global_task(vendor), global_task(vendor, PLAIN, state="replaced")])
    same_claims(plan, without)
    assert not any(item.peer == "10.0.0.2" for item in plan.obligations)
    assert entry_coverage(plan, 1, f"config.{key}[0]") == {
        f"config.{key}[0].neighbor_address": ("unclaimed", SUPERSEDED),
        f"config.{key}[0].{LEAF[vendor]}": ("unclaimed", SUPERSEDED)}
    assert task_rows(plan, 1)[None] == ("unclaimed", SCOPE)


def test_an_activation_a_later_rewrite_retires_is_superseded(callback):  # noqa: F811
    plan = checked(callback, [("eos-01", EOS_AF, af_args({"peer": "10.0.0.2", "activate": True})),
                              global_task("eos", PLAIN, state="replaced")])
    assert not any(item.peer == "10.0.0.2" for item in plan.obligations)
    assert set(entry_coverage(plan, 1, "config.address_family[0].neighbor[0]").values()) == {
        ("unclaimed", SUPERSEDED)}
    assert task_rows(plan, 1)[None] == ("unclaimed", SCOPE)


@pytest.mark.parametrize("vendor", ["ios", "eos"])
def test_a_shutdown_only_neighbor_after_a_rewrite_keeps_its_session_claim(callback, vendor):  # noqa: F811
    key = HOSTS[vendor][2]
    plan = checked(callback, [global_task(vendor, PLAIN, state="replaced"),
                              global_task(vendor, peer2(SHUT[vendor]))])
    assert [(item.kind, dict(item.expected)) for item in plan.obligations if item.peer == "10.0.0.2"] == [
        (bgp.SESSION_ADMIN_DOWN, {})]
    assert set(entry_coverage(plan, 2, f"config.{key}[0]").values()) == {("verified", None)}


def test_a_shutdown_only_neighbor_after_a_rewrite_without_a_summary_row_does_not_pass(callback):  # noqa: F811
    from test_bgp_replaced import FIXTURES, commands, observe, plan_for

    first = global_task("ios", {"neighbor_address": "10.100.0.2", "remote_as": "65002"}, state="replaced")
    second = global_task("ios", {"neighbor_address": "10.100.0.9", "shutdown": {"set": True}})
    plan = plan_for(*[{**item, "host": "ios-01"} for item in captured(callback, [first, second])])
    (session,) = [item for item in plan.obligations if item.peer == "10.100.0.9"]
    assert session.kind == bgp.SESSION_ADMIN_DOWN
    sealed, fragments, _ = observe(plan, commands(
        "cisco.ios.ios", (FIXTURES / "ios_running_bgp_established.txt").read_text(),
        (FIXTURES / "ios_bgp_summary_established.txt").read_text()))
    decision = deciding.reconcile(sealed, fragments)
    assert decision.status != "PASS"
    finding = next(item for item in decision.findings if item.obligation_id == session.obligation_id)
    assert finding.status != "met"


# R7: a later task overwrites or resets a value an earlier task wrote.
@pytest.mark.parametrize("first,second", [(True, False), (False, True), (True, True)],
                         ids=["shut-then-enabled", "enabled-then-shut", "shut-twice"])
@pytest.mark.parametrize("vendor", ["ios", "eos"])
def test_an_overwritten_shutdown_setting_is_superseded(callback, vendor, first, second):  # noqa: F811
    setting = {True: SHUT[vendor], False: OPEN[vendor]}
    plan = checked(callback, [global_task(vendor, peer2(setting[first])),
                              global_task(vendor, peer2(setting[second]))])
    key = HOSTS[vendor][2]
    if first != second:
        assert legacy_withdrawals(plan, 1)[f"config.{key}[0].{LEAF[vendor]}"] == SUPERSEDED
    earlier = entry_coverage(plan, 1, f"config.{key}[0]")
    assert earlier[f"config.{key}[0].neighbor_address"] == ("verified", None)
    assert earlier[f"config.{key}[0].{LEAF[vendor]}"] == (
        ("verified", None) if first == second else ("unclaimed", SUPERSEDED))
    assert set(entry_coverage(plan, 2, f"config.{key}[0]").values()) == {("verified", None)}


def test_a_shutdown_reset_by_a_later_rewrite_is_superseded(callback):  # noqa: F811
    plan = checked(callback, [ios({**NAMED_2, "shutdown": {"set": True}}), ios(NAMED_2, state="replaced")])
    assert legacy_withdrawals(plan, 1)["config.neighbors[0].shutdown.set"] == SUPERSEDED
    assert entry_coverage(plan, 1, "config.neighbors[0]") == {
        "config.neighbors[0].neighbor_address": ("verified", None),
        "config.neighbors[0].remote_as": ("verified", None),
        "config.neighbors[0].shutdown.set": ("unclaimed", SUPERSEDED)}


def test_an_overwritten_activation_is_superseded(callback):  # noqa: F811
    tasks = [("eos-01", EOS_AF, af_args({"peer": "10.0.0.2", "activate": value})) for value in (True, False)]
    plan = checked(callback, tasks)
    assert legacy_withdrawals(plan, 1)["config.address_family[0].neighbor[0].activate"] == SUPERSEDED
    assert entry_coverage(plan, 1, "config.address_family[0].neighbor[0]") == {
        "config.address_family[0].neighbor[0].peer": ("unclaimed", SUPERSEDED),
        "config.address_family[0].neighbor[0].activate": ("unclaimed", SUPERSEDED)}


@pytest.mark.parametrize("state", ["merged", "replaced"])
def test_a_second_remote_as_for_one_neighbor_is_a_conflict(callback, state):  # noqa: F811
    _records, plan = built(callback, [ios(NAMED_2), ios({**NAMED_2, "remote_as": "65003"}, state=state)])
    assert [code for code, _detail in plan.problems] == ["INTENT_CONFLICT"]
    assert plan.obligations == []


# R6: an IOS graceful shutdown. The module sends `neighbor X shutdown graceful N`, so the
# session may stay up past the deadline. The checker cannot see this: the fault is a claim
# with the wrong meaning, not a verified row without a claim. So this case tests the claim.
@pytest.mark.parametrize("remote", [False, True], ids=["no-remote-as", "remote-as"])
@pytest.mark.parametrize("shutdown", [{"set": True, "graceful": 600}, {"graceful": 600}], ids=["set", "graceful-only"])
def test_a_graceful_shutdown_gets_no_session_claim(callback, remote, shutdown):  # noqa: F811
    entry = {"neighbor_address": "10.0.0.2", "shutdown": shutdown, **({"remote_as": "65002"} if remote else {})}
    plan = checked(callback, [ios(PLAIN, entry)])
    without = checked(callback, [ios(PLAIN)])
    # No session claim. A remote AS the entry writes is claimed like any other remote AS.
    assert [(item.kind, dict(item.expected)) for item in plan.obligations if item.peer == "10.0.0.2"] == (
        [(bgp.NEIGHBOR_CONFIGURED, {"remote_as": 65002})] if remote else [])
    assert [item for item in obligations(plan) if item["peer"] != "10.0.0.2"] == obligations(without)
    assert reads(plan) == reads(without)
    found = entry_coverage(plan, 1, "config.neighbors[1]")
    assert found.pop("config.neighbors[1].shutdown.graceful") == ("unclaimed", "no_admission_for_leaf")
    assert set(found.values()) == {("unclaimed", GRACEFUL)}
    # The subject stays named, so a rewrite never claims it absent.
    rewrite = checked(callback, [ios(PLAIN, state="replaced"), ios(entry)])
    (absence,) = [item for item in rewrite.obligations if item.kind == bgp.NEIGHBOR_UNNAMED_ABSENT]
    assert absence.expected["named"] == ("10.0.0.2", "10.0.0.9")


def test_a_graceful_setting_with_shutdown_false_is_an_ordinary_enabled_neighbor(callback):  # noqa: F811
    plan = checked(callback, [ios({**NAMED_2, "shutdown": {"set": False, "graceful": 600}})])
    # As for any IOS `set: false`, the configuration must also show no shutdown line.
    assert {item.kind for item in plan.obligations if item.peer == "10.0.0.2"} == {
        bgp.NEIGHBOR_CONFIGURED, bgp.SESSION_ESTABLISHED, bgp.NEIGHBOR_NO_SHUTDOWN_LINE}


def test_a_stored_graceful_marker_is_admitted_only_as_extraction_writes_it():
    from ansible_collections.converg.verify.plugins.plugin_utils import adapters

    ios_adapter, eos_adapter = (adapters.for_action(HOSTS[vendor][1]) for vendor in ("ios", "eos"))
    fields = ios_adapter.extract({"config": {"as_number": "65001", "neighbors": [
        {"neighbor_address": "10.0.0.2", "shutdown": {"set": True, "graceful": 600}}]}, "state": "merged"})
    assert fields["neighbors"][0] == {"neighbor_address": "10.0.0.2", "shutdown": {"set": True},
                                      bgp.GRACEFUL_MARK: True}
    assert ios_adapter.invalid_fields(fields) == ()
    for adapter, forged in ((ios_adapter, "yes"), (eos_adapter, True)):
        neighbor = {"neighbor_address": "10.0.0.2", bgp.GRACEFUL_MARK: forged}
        key = HOSTS["ios" if adapter is ios_adapter else "eos"][2]
        assert adapter.invalid_fields({**fields, "neighbors": [neighbor]}) == (f"config.{key}[0].shutdown.graceful",)


# A graceful shutdown across tasks. The module sends `neighbor X shutdown graceful N` for the
# graceful entry, so the session goes down only after N seconds. When the graceful word is the
# last shutdown word of the run, no session claim is true at once, in either task order; the
# other claims stay. Each case names: the tasks, the index of the graceful task, and the label
# of each other entry's leaf that changes (every other leaf of that entry stays verified).
GRACE_2 = {"neighbor_address": "10.0.0.2", "shutdown": {"set": True, "graceful": 600}}
UP_2 = {"neighbor_address": "10.0.0.2", "shutdown": {"set": False}}
DOWN_2 = {"neighbor_address": "10.0.0.2", "shutdown": {"set": True}}
GRACEFUL_LAST = {
    "remote-then-graceful": ([ios(NAMED_2), ios(GRACE_2)], 1, {}),
    "graceful-then-remote": ([ios(GRACE_2), ios(NAMED_2)], 0, {}),
    "remote-up-then-graceful": ([ios({**NAMED_2, **UP_2}), ios(GRACE_2)], 1,
                                {(1, "config.neighbors[0].shutdown.set"): SUPERSEDED}),
    "remote-down-then-graceful": ([ios({**NAMED_2, **DOWN_2}), ios(GRACE_2)], 1,
                                  {(1, "config.neighbors[0].shutdown.set"): SUPERSEDED}),
    "replaced-remote-then-graceful": ([ios(NAMED_2, state="replaced"), ios(GRACE_2)], 1, {}),
    "down-only-then-graceful": ([ios(DOWN_2), ios(GRACE_2)], 1,
                                {(1, "config.neighbors[0].neighbor_address"): SUPERSEDED,
                                 (1, "config.neighbors[0].shutdown.set"): SUPERSEDED}),
    "up-only-then-graceful": ([ios(UP_2), ios(GRACE_2)], 1,
                              {(1, "config.neighbors[0].neighbor_address"): SUPERSEDED,
                               (1, "config.neighbors[0].shutdown.set"): SUPERSEDED}),
    "replaced-remote-up-then-graceful": ([ios({**NAMED_2, **UP_2}, state="replaced"), ios(GRACE_2)], 1,
                                         {(1, "config.neighbors[0].shutdown.set"): SUPERSEDED}),
}


def _session_claim(item, peer):
    """A session claim of the peer, or the configuration claim an IOS `set: false` adds to it."""
    return item["peer"] == peer and (item["kind"].startswith("bgp.session.")
                                     or item["kind"] == bgp.NEIGHBOR_NO_SHUTDOWN_LINE)


def _without_session_of_2(plan):
    return [item for item in obligations(plan) if not _session_claim(item, "10.0.0.2")]


@pytest.mark.parametrize("case", sorted(GRACEFUL_LAST))
def test_a_graceful_shutdown_written_last_withholds_the_session_claim_of_every_task(callback, case):  # noqa: F811
    items, graceful, changed = GRACEFUL_LAST[case]
    plan = checked(callback, items)
    without = checked(callback, [item for number, item in enumerate(items) if number != graceful])
    # Nothing changes but the session claim of 10.0.0.2, which is gone. When that was the only
    # claim of the run, the process claim it carried goes too.
    expected = _without_session_of_2(without)
    if not any(item["peer"] for item in expected):
        expected = []
    assert obligations(plan) == expected
    assert not any(item.peer == "10.0.0.2" and item.kind.startswith("bgp.session.") for item in plan.obligations)
    sequence = graceful + 1
    found = entry_coverage(plan, sequence, "config.neighbors[0]")
    assert found.pop("config.neighbors[0].shutdown.graceful") == ("unclaimed", "no_admission_for_leaf")
    assert set(found.values()) == {("unclaimed", GRACEFUL)}
    other = 2 if graceful == 0 else 1
    for path, label in entry_coverage(plan, other, "config.neighbors[0]").items():
        expected = changed.get((other, path))
        assert label == (("unclaimed", expected) if expected else ("verified", None)), path
    # A task row stays verified only while one of its leaves does.
    rows = task_rows(plan, other)
    leaves_verified = any(label == ("verified", None) for path, label in rows.items()
                          if path and path.startswith("config.neighbors"))
    assert (rows[None] == ("verified", None)) is leaves_verified


def test_a_remote_as_keeps_its_configured_claim_beside_a_graceful_shutdown(callback):  # noqa: F811
    plan = checked(callback, [ios(NAMED_2), ios(GRACE_2)])
    assert [item.kind for item in plan.obligations if item.peer == "10.0.0.2"] == [bgp.NEIGHBOR_CONFIGURED]


def test_a_replaced_graceful_entry_resets_the_remote_as_of_an_earlier_task(callback):  # noqa: F811
    # Under replaced the module sends `no neighbor X remote-as N` for an entry without a remote AS,
    # a graceful one too, so the earlier remote AS is not claimed.
    plan = checked(callback, [ios(PLAIN, NAMED_2), ios(PLAIN, GRACE_2, state="replaced")])
    assert not any(item.peer == "10.0.0.2" for item in plan.obligations if item.kind != bgp.NEIGHBOR_UNNAMED_ABSENT)
    (absence,) = [item for item in plan.obligations if item.kind == bgp.NEIGHBOR_UNNAMED_ABSENT]
    assert absence.expected["named"] == ("10.0.0.2", "10.0.0.9")
    assert set(entry_coverage(plan, 1, "config.neighbors[1]").values()) == {
        ("unclaimed", "remote_as_reset_by_replace")}
    # The rewrite resets the remote AS, which has no platform default; the local AS is the task's own.
    rows = task_rows(plan, 2)
    assert rows["remote_as"] == ("unclaimed", "no_platform_default")
    assert "local_as" not in rows


# The module cannot see a graceful line in the device configuration (its parser drops it). A
# later `shutdown: {set: false}`, a later entry without a shutdown setting, and a later replaced
# task that names the neighbor all send nothing for it, so the graceful line stays. Measured
# offline on the floor and newest cisco.ios, with a hand-written running configuration.
SET_2 = "config.neighbors[0].shutdown.set"
GRACEFUL_KEPT = {
    "graceful-then-replaced-remote": ([ios(GRACE_2), ios(NAMED_2, state="replaced")], {}),
    # The graceful entry's remote AS is claimed, so the later address stays verified by that claim.
    "graceful-remote-then-up": ([ios({**GRACE_2, "remote_as": "65002"}), ios(UP_2)], {(2, SET_2): GRACEFUL}),
    "graceful-then-up-only": ([ios(GRACE_2), ios(UP_2)], {
        (2, SET_2): GRACEFUL, (2, "config.neighbors[0].neighbor_address"): GRACEFUL}),
    "graceful-then-replaced-remote-up": ([ios(GRACE_2), ios({**NAMED_2, **UP_2}, state="replaced")],
                                         {(2, SET_2): GRACEFUL}),
    "graceful-then-replaced-remote-then-up": ([ios(GRACE_2), ios(NAMED_2, state="replaced"), ios(UP_2)],
                                              {(3, SET_2): GRACEFUL}),
}
# A plain shutdown replaces the graceful line (the module sends `neighbor X shutdown`), and a
# replaced task without the neighbor removes it (`no neighbor X`). The claims then stand.
GRACEFUL_CLEARED = {
    "graceful-remote-then-down": [ios({**GRACE_2, "remote_as": "65002"}), ios(DOWN_2)],
    "graceful-then-down-only": [ios(GRACE_2), ios(DOWN_2)],
    "graceful-then-replaced-remote-down": [ios(GRACE_2), ios({**NAMED_2, **DOWN_2}, state="replaced")],
    "graceful-then-down-then-up": [ios(GRACE_2), ios(DOWN_2), ios(UP_2)],
    "graceful-then-retired-then-remote": [
        ios(GRACE_2), ios({"neighbor_address": "10.0.0.9", "remote_as": "65009"}, state="replaced"), ios(NAMED_2)],
}


def _address_only(items):
    """The same tasks with each graceful entry cut to its address and the remote AS it writes."""
    def plain(neighbor):
        graceful = isinstance(neighbor.get("shutdown"), dict) and "graceful" in neighbor["shutdown"]
        kept = {key: neighbor[key] for key in ("neighbor_address", "remote_as") if key in neighbor}
        return kept if graceful else neighbor
    return [(host, action, {**args, "config": {**args["config"], "neighbors": [
        plain(neighbor) for neighbor in args["config"]["neighbors"]]}}) for host, action, args in items]


@pytest.mark.parametrize("case", sorted(GRACEFUL_KEPT))
def test_a_graceful_shutdown_written_first_withholds_the_session_claim(callback, case):  # noqa: F811
    items, changed = GRACEFUL_KEPT[case]
    plan = checked(callback, items)
    assert not any(item.peer == "10.0.0.2" and item.kind.startswith("bgp.session.") for item in plan.obligations)
    # Nothing changes but the session claim of 10.0.0.2, which is gone. When that was the only
    # claim of the run, the process claim it carried goes too.
    expected = _without_session_of_2(checked(callback, _address_only(items)))
    if not any(item["peer"] for item in expected):
        expected = []
    assert obligations(plan) == expected
    if any("remote_as" in neighbor for _host, _action, args in items for neighbor in args["config"]["neighbors"]):
        assert [item.kind for item in plan.obligations if item.peer == "10.0.0.2"] == [bgp.NEIGHBOR_CONFIGURED]
    found = entry_coverage(plan, 1, "config.neighbors[0]")
    assert found.pop("config.neighbors[0].shutdown.graceful") == ("unclaimed", "no_admission_for_leaf")
    assert set(found.values()) == {("unclaimed", GRACEFUL)}
    for sequence in range(2, len(items) + 1):
        for path, label in entry_coverage(plan, sequence, "config.neighbors[0]").items():
            reason = changed.get((sequence, path))
            assert label == (("unclaimed", reason) if reason else ("verified", None)), (sequence, path)


@pytest.mark.parametrize("case", sorted(GRACEFUL_CLEARED))
def test_a_plain_shutdown_or_a_retire_after_a_graceful_one_keeps_the_claims(callback, case):  # noqa: F811
    items = GRACEFUL_CLEARED[case]
    plan = checked(callback, items)
    assert obligations(plan) == obligations(checked(callback, _address_only(items)))
    assert any(item.peer == "10.0.0.2" and item.kind.startswith("bgp.session.") for item in plan.obligations)
    last = len(items)
    for path, label in entry_coverage(plan, last, "config.neighbors[0]").items():
        assert label == ("verified", None), path


def test_a_later_graceful_entry_keeps_the_neighbor_graceful(callback):  # noqa: F811
    items = [ios({**GRACE_2, "remote_as": "65002"}), ios({**GRACE_2, "shutdown": {"set": True, "graceful": 300}})]
    plan = checked(callback, items)
    # The first entry's remote AS is still claimed; no session claim is made.
    assert [item.kind for item in plan.obligations if item.peer == "10.0.0.2"] == [bgp.NEIGHBOR_CONFIGURED]
    for sequence in (1, 2):
        found = entry_coverage(plan, sequence, "config.neighbors[0]")
        assert found.pop("config.neighbors[0].shutdown.graceful") == ("unclaimed", "no_admission_for_leaf")
        assert set(found.values()) == {("unclaimed", GRACEFUL)}


@pytest.mark.parametrize("order", ["named-first", "graceful-first"])
def test_an_entry_with_only_the_address_beside_a_graceful_shutdown_says_graceful(callback, order):  # noqa: F811
    named = ios(PLAIN, {"neighbor_address": "10.0.0.2"})
    items = [named, ios(GRACE_2)] if order == "named-first" else [ios(GRACE_2), named]
    plan = checked(callback, items)
    assert not any(item.peer == "10.0.0.2" for item in plan.obligations)
    sequence = 1 if order == "named-first" else 2
    assert entry_coverage(plan, sequence, "config.neighbors[1]") == {
        "config.neighbors[1].neighbor_address": ("unclaimed", GRACEFUL)}


# A later rewrite retires a neighbor and a later task writes it again. The final claims come from
# the last task alone, so no leaf of the first entry stays verified, even one that wrote the same
# value again: the device lost what the first task wrote.
AS_3 = {"neighbor_address": "10.0.0.2", "remote_as": "65003"}
RECREATED = {
    "remote-as-changed": (NAMED_2, AS_3),
    "remote-as-same": (NAMED_2, NAMED_2),
    "shutdown-same": ({**NAMED_2, "shut": True}, {**AS_3, "shut": True}),
    "shutdown-changed": ({**NAMED_2, "shut": True}, {**AS_3, "shut": False}),
}


def _shut(vendor, entry):
    entry = dict(entry)
    if "shut" in entry:
        entry.update((SHUT if entry.pop("shut") else OPEN)[vendor])
    return entry


@pytest.mark.parametrize("case", sorted(RECREATED))
@pytest.mark.parametrize("vendor", ["ios", "eos"])
def test_a_retired_and_recreated_neighbor_keeps_no_label_of_the_earlier_entry(callback, vendor, case):  # noqa: F811
    first, last = (_shut(vendor, entry) for entry in RECREATED[case])
    key = HOSTS[vendor][2]
    rewrite = global_task(vendor, PLAIN, state="replaced")
    plan = checked(callback, [global_task(vendor, first), rewrite, global_task(vendor, last)])
    without = checked(callback, [global_task(vendor), rewrite, global_task(vendor, last)])
    same_claims(plan, without)
    (configured,) = [item for item in plan.obligations
                     if item.peer == "10.0.0.2" and item.kind == bgp.NEIGHBOR_CONFIGURED]
    assert configured.expected["remote_as"] == int(last["remote_as"])
    assert legacy_withdrawals(plan, 1)[f"config.{key}[0].neighbor_address"] == SUPERSEDED
    earlier = entry_coverage(plan, 1, f"config.{key}[0]")
    assert earlier and set(earlier.values()) == {("unclaimed", SUPERSEDED)}, earlier
    assert task_rows(plan, 1)[None] == ("unclaimed", SCOPE)
    assert set(entry_coverage(plan, 3, f"config.{key}[0]").values()) == {("verified", None)}


def test_a_retired_and_recreated_activation_keeps_no_label_of_the_earlier_entry(callback):  # noqa: F811
    activation = ("eos-01", EOS_AF, af_args({"peer": "10.0.0.2", "activate": True}))
    rewrite = global_task("eos", PLAIN, state="replaced")
    plan = checked(callback, [activation, rewrite, activation])
    assert legacy_withdrawals(plan, 1)["config.address_family[0].neighbor[0].activate"] == SUPERSEDED
    without = checked(callback, [("eos-01", EOS_AF, af_args(ACT8)), rewrite, activation])
    assert [item.kind for item in plan.obligations if item.peer == "10.0.0.2"] == [bgp.NEIGHBOR_ACTIVATED]
    assert [item for item in obligations(plan) if item["peer"] == "10.0.0.2"] == [
        item for item in obligations(without) if item["peer"] == "10.0.0.2"]
    assert set(entry_coverage(plan, 1, "config.address_family[0].neighbor[0]").values()) == {
        ("unclaimed", SUPERSEDED)}
    assert task_rows(plan, 1)[None] == ("unclaimed", SCOPE)
    assert set(entry_coverage(plan, 3, "config.address_family[0].neighbor[0]").values()) == {("verified", None)}


# A graceful entry under replaced keeps a remote AS it writes. Written and equal, the earlier claim
# stands; written and different, the ordinary conflict rule applies; left out, it resets the AS.
GRACE_AS = {"equal": "65002", "different": "65003"}


def test_a_graceful_replaced_entry_that_writes_the_same_remote_as_keeps_the_earlier_claim(callback):  # noqa: F811
    graceful = {**GRACE_2, "remote_as": "65002"}
    plan = checked(callback, [ios(NAMED_2), ios(graceful, state="replaced")])
    ordinary = checked(callback, [ios(NAMED_2), ios(NAMED_2, state="replaced")])
    assert obligations(plan) == _without_session_of_2(ordinary)
    assert [(item.kind, dict(item.expected)) for item in plan.obligations if item.peer == "10.0.0.2"] == [
        (bgp.NEIGHBOR_CONFIGURED, {"remote_as": 65002})]
    assert set(entry_coverage(plan, 1, "config.neighbors[0]").values()) == {("verified", None)}
    graceful_rows = entry_coverage(plan, 2, "config.neighbors[0]")
    assert graceful_rows.pop("config.neighbors[0].shutdown.graceful") == ("unclaimed", "no_admission_for_leaf")
    # The graceful entry's own leaves stay unclaimed.
    assert set(graceful_rows.values()) == {("unclaimed", GRACEFUL)}


@pytest.mark.parametrize("state", ["merged", "replaced"])
def test_a_graceful_entry_that_writes_another_remote_as_follows_the_conflict_rule(callback, state):  # noqa: F811
    _records, plan = built(callback, [ios(NAMED_2), ios({**GRACE_2, "remote_as": "65003"}, state=state)])
    _records, ordinary = built(callback, [ios(NAMED_2), ios(AS_3, state=state)])
    assert [code for code, _detail in plan.problems] == [code for code, _detail in ordinary.problems]
    assert [code for code, _detail in plan.problems] == ["INTENT_CONFLICT"]


def test_a_graceful_replaced_entry_that_leaves_the_remote_as_out_resets_it(callback):  # noqa: F811
    plan = checked(callback, [ios(NAMED_2), ios(GRACE_2, state="replaced")])
    assert not any(item.peer == "10.0.0.2" for item in plan.obligations)
    assert set(entry_coverage(plan, 1, "config.neighbors[0]").values()) == {("unclaimed", "remote_as_reset_by_replace")}


@pytest.mark.parametrize("vendor", ["ios", "eos"])
def test_a_remote_as_a_later_replaced_task_resets_says_superseded_when_the_neighbor_keeps_no_claim(callback, vendor):  # noqa: F811
    # The earlier task named the remote AS, so `remote_as_not_named` is not true of its entry.
    key = HOSTS[vendor][2]
    rewrite = global_task(vendor, PLAIN, {"neighbor_address": "10.0.0.2"}, state="replaced")
    plan = checked(callback, [global_task(vendor, NAMED_2), rewrite])
    without = checked(callback, [global_task(vendor, {"neighbor_address": "10.0.0.2"}), rewrite])
    same_claims(plan, without)
    assert not any(item.peer == "10.0.0.2" for item in plan.obligations)
    assert set(entry_coverage(plan, 1, f"config.{key}[0]").values()) == {("unclaimed", SUPERSEDED)}
    # The rewrite's own entry is what reset the remote AS, so `remote_as_not_named` is not true of it.
    assert set(entry_coverage(plan, 2, f"config.{key}[1]").values()) == {("unclaimed", "remote_as_reset_by_replace")}


@pytest.mark.parametrize("earlier", [(), ({"neighbor_address": "10.0.0.2"},)], ids=["alone", "after-address-only"])
@pytest.mark.parametrize("vendor", ["ios", "eos"])
def test_a_replaced_entry_that_names_only_the_address_after_an_earlier_task_says_it_resets_the_remote_as(
        callback, vendor, earlier):  # noqa: F811
    # The module sends `no neighbor X remote-as` for such an entry (measured offline). After an
    # earlier task wrote the neighbor, converg cannot tell from the composed run whether that task
    # named a remote AS, so the entry takes the reason that is true either way. Alone, no task of
    # the run names a remote AS, and the entry keeps `remote_as_not_named`.
    key = HOSTS[vendor][2]
    rewrite = global_task(vendor, PLAIN, {"neighbor_address": "10.0.0.2"}, state="replaced")
    plan = checked(callback, [*(global_task(vendor, entry) for entry in earlier), rewrite])
    assert not any(item.peer == "10.0.0.2" for item in plan.obligations)
    last = len(earlier) + 1
    reason = "remote_as_reset_by_replace" if earlier else "remote_as_not_named"
    assert set(entry_coverage(plan, last, f"config.{key}[1]").values()) == {("unclaimed", reason)}
    if earlier:
        # No task names a remote AS or a shutdown setting before the rewrite.
        assert set(entry_coverage(plan, 1, f"config.{key}[0]").values()) == {("unclaimed", "remote_as_not_named")}


@pytest.mark.parametrize("vendor", ["ios", "eos"])
def test_a_replaced_address_only_entry_after_an_earlier_entry_of_its_task_says_it_resets_the_remote_as(
        callback, vendor):  # noqa: F811
    # One replaced task names .2 with a remote AS and then .2 with its address only. Composition
    # resets the remote AS at the last entry, as the module does. The task did name .2's remote AS,
    # so `remote_as_not_named` is not true of the last entry; it takes the reason an earlier task gives.
    key = HOSTS[vendor][2]
    plan = checked(callback, [global_task(vendor, PLAIN, NAMED_2, {"neighbor_address": "10.0.0.2"}, state="replaced")])
    assert not any(item.peer == "10.0.0.2" for item in plan.obligations)
    assert set(entry_coverage(plan, 1, f"config.{key}[1]").values()) == {("unclaimed", "superseded_by_later_entry")}
    assert set(entry_coverage(plan, 1, f"config.{key}[2]").values()) == {("unclaimed", "remote_as_reset_by_replace")}
    assert set(entry_coverage(plan, 1, f"config.{key}[0]").values()) == {("verified", None)}
    # An earlier entry of another neighbor, or one of .2 that names no remote AS, changes nothing.
    for earlier in ({"neighbor_address": "10.0.0.3", "remote_as": "65003"}, {"neighbor_address": "10.0.0.2"}):
        plan = checked(callback, [global_task(vendor, PLAIN, earlier, {"neighbor_address": "10.0.0.2"},
                                              state="replaced")])
        assert set(entry_coverage(plan, 1, f"config.{key}[2]").values()) == {("unclaimed", "remote_as_not_named")}

@pytest.mark.parametrize("same_task", [True, False], ids=["same-task", "later-task"])
def test_a_graceful_entry_a_later_plain_shutdown_clears_says_so(callback, same_task):  # noqa: F811
    # Every entry of the clearing task writes `shutdown.set: true`, so converg clears its graceful
    # record and claims the administrative shutdown. The graceful entry's setting is replaced.
    items = [ios(GRACE_2, DOWN_2)] if same_task else [ios(GRACE_2), ios(DOWN_2)]
    plan = checked(callback, items)
    assert [item.kind for item in plan.obligations if item.peer == "10.0.0.2"] == [bgp.SESSION_ADMIN_DOWN]
    assert entry_coverage(plan, 1, "config.neighbors[0]") == {
        "config.neighbors[0].neighbor_address": ("verified", None),
        "config.neighbors[0].shutdown.graceful": ("unclaimed", "no_admission_for_leaf"),
        "config.neighbors[0].shutdown.set": ("unclaimed", LATER_ENTRY if same_task else SUPERSEDED)}


# A rewrite retires a neighbor an earlier graceful entry wrote. The rewrite removed what that entry
# wrote, so its leaves say so, as an ordinary entry's do, also when a later task writes the neighbor
# again. Its graceful parameter keeps the reason it has without any claim.
GRACEFUL_RETIRED = {"retired": (), "recreated-remote-as": (NAMED_2,),
                    "recreated-address": ({"neighbor_address": "10.0.0.2"},)}


@pytest.mark.parametrize("case", sorted(GRACEFUL_RETIRED))
def test_a_graceful_entry_a_later_rewrite_retires_is_superseded(callback, case):  # noqa: F811
    later = [ios(entry) for entry in GRACEFUL_RETIRED[case]]
    rewrite = ios(PLAIN, state="replaced")
    plan = checked(callback, [ios({**GRACE_2, "remote_as": "65002"}), rewrite, *later])
    without = checked(callback, [ios(), rewrite, *later])
    same_claims(plan, without)
    assert entry_coverage(plan, 1, "config.neighbors[0]") == {
        "config.neighbors[0].neighbor_address": ("unclaimed", SUPERSEDED),
        "config.neighbors[0].remote_as": ("unclaimed", SUPERSEDED),
        "config.neighbors[0].shutdown.set": ("unclaimed", SUPERSEDED),
        "config.neighbors[0].shutdown.graceful": ("unclaimed", "no_admission_for_leaf")}


# A later task writes the retired neighbor again in a way converg claims nothing about: by its
# address alone, or as a peer group member. The earlier entry's leaves keep the retirement reason;
# only the later entry takes the recreated neighbor's own reason.
UNCLAIMED_AGAIN = {"address-only": ({"neighbor_address": "10.0.0.2"}, "remote_as_not_named"),
                   "member": (MEMBER, MEMBER_REASON)}


@pytest.mark.parametrize("case", sorted(UNCLAIMED_AGAIN))
@pytest.mark.parametrize("vendor", ["ios", "eos"])
def test_a_retired_neighbor_written_again_without_a_claim_keeps_the_retirement_reason(callback, vendor, case):  # noqa: F811
    last, reason = UNCLAIMED_AGAIN[case]
    key = HOSTS[vendor][2]
    rewrite = global_task(vendor, PLAIN, state="replaced")
    plan = checked(callback, [global_task(vendor, NAMED_2), rewrite, global_task(vendor, last)])
    without = checked(callback, [global_task(vendor), rewrite, global_task(vendor, last)])
    same_claims(plan, without)
    assert not any(item.peer == "10.0.0.2" for item in plan.obligations)
    assert set(entry_coverage(plan, 1, f"config.{key}[0]").values()) == {("unclaimed", SUPERSEDED)}
    assert set(entry_coverage(plan, 3, f"config.{key}[0]").values()) == {("unclaimed", reason)}


def test_a_retired_activation_written_again_by_a_member_keeps_the_retirement_reason(callback):  # noqa: F811
    activation = ("eos-01", EOS_AF, af_args({"peer": "10.0.0.2", "activate": True}))
    rewrite = global_task("eos", PLAIN, state="replaced")
    plan = checked(callback, [activation, rewrite, global_task("eos", MEMBER)])
    assert not any(item.peer == "10.0.0.2" for item in plan.obligations)
    assert set(entry_coverage(plan, 1, "config.address_family[0].neighbor[0]").values()) == {
        ("unclaimed", SUPERSEDED)}
    assert set(entry_coverage(plan, 3, "config.neighbor[0]").values()) == {("unclaimed", MEMBER_REASON)}


def test_two_spellings_of_the_default_vrf_in_one_task_name_the_later_entry(callback):  # noqa: F811
    # An omitted vrf and `vrf: default` are the same cell, so the second family's entry is the
    # later entry of the same task for this peer. There is no later task.
    args = {"config": {"as_number": "65002", "address_family": [
        {"afi": "ipv4", "neighbor": [{"peer": "10.0.0.2", "activate": True}]},
        {"afi": "ipv4", "vrf": "default", "neighbor": [{"peer": "10.0.0.2", "activate": False}]}]},
        "state": "merged"}
    plan = checked(callback, [("eos-01", EOS_AF, args)])
    assert [item.kind for item in plan.obligations if item.peer == "10.0.0.2"] == [bgp.NEIGHBOR_NOT_ACTIVATED]
    assert entry_coverage(plan, 1, "config.address_family[0].neighbor[0]") == {
        "config.address_family[0].neighbor[0].peer": ("unclaimed", "superseded_in_same_task"),
        "config.address_family[0].neighbor[0].activate": ("unclaimed", LATER_ENTRY)}
    assert set(entry_coverage(plan, 1, "config.address_family[1].neighbor[0]").values()) == {("verified", None)}


def test_a_remote_as_a_later_rewrite_resets_is_superseded_while_an_activation_keeps_the_neighbor(callback):  # noqa: F811
    # The rewrite names 10.0.0.2 without a remote AS, so the module strips it. The activation of the
    # last task keeps the neighbor claimed, but no claim states the earlier remote AS.
    rewrite = global_task("eos", PLAIN, {"neighbor_address": "10.0.0.2"}, state="replaced")
    activation = ("eos-01", EOS_AF, af_args({"peer": "10.0.0.2", "activate": True}))
    plan = checked(callback, [global_task("eos", NAMED_2), rewrite, activation])
    assert legacy_withdrawals(plan, 1)["config.neighbor[0].remote_as"] == SUPERSEDED
    without = checked(callback, [global_task("eos", {"neighbor_address": "10.0.0.2"}), rewrite, activation])
    same_claims(plan, without)
    assert [item.kind for item in plan.obligations if item.peer == "10.0.0.2"] == [bgp.NEIGHBOR_ACTIVATED]
    assert entry_coverage(plan, 1, "config.neighbor[0]") == {
        "config.neighbor[0].neighbor_address": ("verified", None),
        "config.neighbor[0].remote_as": ("unclaimed", SUPERSEDED)}


# One task with two entries for the same neighbor that write opposite settings. Composition keeps
# the later entry's value, so the earlier entry's setting is not claimed. No later task exists, so
# the reason names the later entry. converg does not reject the task: what the vendor module does
# with duplicate entries is not measured.
LATER_ENTRY = "superseded_by_later_entry"


@pytest.mark.parametrize("vendor", ["ios", "eos"])
def test_an_earlier_entry_of_the_same_task_is_superseded_by_the_later_entry(callback, vendor):  # noqa: F811
    key = HOSTS[vendor][2]
    first, second = {**AS_3, **SHUT[vendor]}, {**AS_3, **OPEN[vendor]}
    plan = checked(callback, [global_task(vendor, first, second)])
    without = checked(callback, [global_task(vendor, second)])
    same_claims(plan, without)
    assert entry_coverage(plan, 1, f"config.{key}[0]") == {
        f"config.{key}[0].neighbor_address": ("verified", None),
        f"config.{key}[0].remote_as": ("verified", None),
        f"config.{key}[0].{LEAF[vendor]}": ("unclaimed", LATER_ENTRY)}
    assert set(entry_coverage(plan, 1, f"config.{key}[1]").values()) == {("verified", None)}
    # A later task that writes the setting again is still the later task.
    plan = checked(callback, [global_task(vendor, first), global_task(vendor, second)])
    assert entry_coverage(plan, 1, f"config.{key}[0]")[f"config.{key}[0].{LEAF[vendor]}"] == ("unclaimed", SUPERSEDED)


def test_an_earlier_activation_of_the_same_family_is_superseded_by_the_later_entry(callback):  # noqa: F811
    entries = ({"peer": "10.0.0.2", "activate": True}, {"peer": "10.0.0.2", "activate": False})
    plan = checked(callback, [("eos-01", EOS_AF, af_args(*entries))])
    without = checked(callback, [("eos-01", EOS_AF, af_args(entries[1]))])
    same_claims(plan, without)
    assert entry_coverage(plan, 1, "config.address_family[0].neighbor[0]") == {
        "config.address_family[0].neighbor[0].peer": ("unclaimed", "superseded_in_same_task"),
        "config.address_family[0].neighbor[0].activate": ("unclaimed", LATER_ENTRY)}
    assert set(entry_coverage(plan, 1, "config.address_family[0].neighbor[1]").values()) == {("verified", None)}


def test_a_shutdown_a_later_graceful_entry_of_the_same_task_replaces_is_superseded_by_it(callback):  # noqa: F811
    plan = checked(callback, [ios(PLAIN, DOWN_2, GRACE_2)])
    assert not any(item.peer == "10.0.0.2" for item in plan.obligations)
    assert set(entry_coverage(plan, 1, "config.neighbors[1]").values()) == {("unclaimed", LATER_ENTRY)}


@pytest.mark.parametrize("vendor", ["ios", "eos"])
def test_a_later_entry_of_a_replaced_task_that_leaves_a_setting_out_resets_it(callback, vendor):  # noqa: F811
    key = HOSTS[vendor][2]
    plan = checked(callback, [global_task(vendor, PLAIN, {**AS_3, **SHUT[vendor]}, AS_3, state="replaced")])
    assert [item.kind for item in plan.obligations if item.peer == "10.0.0.2"] == [
        bgp.NEIGHBOR_CONFIGURED, bgp.SESSION_ESTABLISHED]
    assert entry_coverage(plan, 1, f"config.{key}[1]")[f"config.{key}[1].{LEAF[vendor]}"] == (
        "unclaimed", LATER_ENTRY)


def test_a_remote_as_a_later_entry_of_a_replaced_task_resets_is_superseded_by_it(callback):  # noqa: F811
    activation = ("eos-01", EOS_AF, af_args({"peer": "10.0.0.2", "activate": True}))
    plan = checked(callback, [global_task("eos", PLAIN, AS_3, peer2(SHUT["eos"]), state="replaced"), activation])
    assert [item.kind for item in plan.obligations if item.peer == "10.0.0.2"] == [bgp.NEIGHBOR_ACTIVATED]
    assert entry_coverage(plan, 1, "config.neighbor[1]") == {
        "config.neighbor[1].neighbor_address": ("verified", None),
        "config.neighbor[1].remote_as": ("unclaimed", LATER_ENTRY)}


# Two VRF entries that name no neighbor. Each keeps its own written path and name, so a claim in
# one VRF's cell keeps only that entry's name verified.
BLUE_9 = {"vrf": "BLUE", "neighbor": [{"neighbor_address": "10.1.0.9", "remote_as": "65019"}]}


@pytest.mark.parametrize("order", [("BLUE", "RED"), ("RED", "BLUE")], ids="-".join)
def test_each_empty_vrf_entry_is_judged_by_its_own_name(callback, order):  # noqa: F811
    first = eos_vrfs(*({"vrf": name} for name in order), neighbors=[PLAIN])
    records = captured(callback, [first, eos_vrfs(BLUE_9)])
    plan = planning.build_plan(records, HOSTVARS)
    assert plan.problems == []
    assert verified_rows.violations(plan, records) == []
    without_red = checked(callback, [eos_vrfs({"vrf": "BLUE"}, neighbors=[PLAIN]), eos_vrfs(BLUE_9)])
    same_claims(plan, without_red)
    rows, blue = task_rows(plan, 1), order.index("BLUE")
    assert rows[f"config.vrfs[{blue}].vrf"] == ("verified", None)
    assert rows[f"config.vrfs[{1 - blue}].vrf"] == ("unclaimed", SCOPE)
    assert task_rows(without_red, 1)["config.vrfs[0].vrf"] == ("verified", None)
    assert rows["state"] == ("unclaimed", SCOPE)
    assert {state for path, state in rows.items() if path is None or path != "state" and not path.startswith("config.vrfs[")} == {
        ("verified", None)}
    assert records[0]["fields"]["vrf_entries"] == [
        {"path": f"config.vrfs[{number}]", "vrf": name} for number, name in enumerate(order)]


def test_a_vrf_entry_without_a_stored_name_is_never_verified(callback):  # noqa: F811
    # A record stored before VRF entries kept their names: the name is not inferred from the others.
    records = captured(callback, [eos_vrfs({"vrf": "BLUE"}, neighbors=[PLAIN]), eos_vrfs(BLUE_9)])
    assert task_rows(planning.build_plan(records, HOSTVARS), 1)["config.vrfs[0].vrf"] == ("verified", None)
    records[0] = {**records[0], "fields": {key: value for key, value in records[0]["fields"].items()
                                           if key != "vrf_entries"}}
    plan = planning.build_plan(records, HOSTVARS)
    assert [code for code, _ in plan.problems] == ["INTEGRITY_FAILED"]
    assert all(row["disposition"] != "verified" for row in plan.coverage)


def test_stored_vrf_entries_are_admitted_only_as_extraction_writes_them():
    from ansible_collections.converg.verify.plugins.plugin_utils import adapters

    adapter = adapters.for_action(HOSTS["eos"][1])
    _host, _action, args = eos_vrfs({"vrf": "RED"}, BLUE_9, neighbors=[PLAIN])
    fields = adapter.extract(args)
    assert fields["vrf_entries"] == [{"path": "config.vrfs[0]", "vrf": "RED"}, {"path": "config.vrfs[1]", "vrf": "BLUE"}]
    assert adapter.invalid_fields(fields) == ()
    red, blue = fields["vrf_entries"]
    forged = {
        "unknown-name": [red, {**blue, "vrf": "GREEN"}],
        "unlisted-name": [red],
        # Omit the empty RED entry while retaining BLUE's neighbor ownership: only the
        # requirement to cover every declared VRF name can reject this mapping.
        "unlisted-empty-name": [blue],
        "same-path": [red, {**blue, "path": red["path"]}],
        "extra-key": [red, {**blue, "neighbor": []}],
        "other-list": [red, {**blue, "path": "config.neighbor[1]"}],
        "leading-zero": [red, {**blue, "path": "config.vrfs[01]"}],
        "swapped": [{**red, "vrf": "BLUE"}, {**blue, "vrf": "RED"}],
        "not-a-list": {"config.vrfs[0]": "RED"},
    }
    for name, entries in forged.items():
        assert adapter.invalid_fields({**fields, "vrf_entries": entries}) == ("config.vrfs",), name
    # A record without the field is a record stored before it existed; it stays admitted.
    assert adapter.invalid_fields({key: value for key, value in fields.items() if key != "vrf_entries"}) == ()
    ios_adapter = adapters.for_action(HOSTS["ios"][1])
    ios_fields = ios_adapter.extract(global_task("ios", PLAIN)[2])
    assert "vrf_entries" not in ios_fields
    assert ios_adapter.invalid_fields({**ios_fields, "vrf_entries": [], "vrfs": []}) == ("config.vrfs",)


# A genuine capture: an empty BLUE entry, then RED with a neighbor. The forged mapping moves RED
# to the BLUE entry's path and BLUE to a slot the task never wrote; the RED neighbor's own entry
# path is then in no mapping.
ORPHAN_ARGS = {"config": {"as_number": "65002", "neighbor": [{"neighbor_address": "10.0.0.8", "remote_as": "65008"}],
                          "vrfs": [{"vrf": "BLUE"}, {"vrf": "RED", "neighbor": [
                              {"neighbor_address": "10.2.0.9", "remote_as": "65029"}]}]}, "state": "merged"}
ORPHAN_ENTRIES = [{"path": "config.vrfs[0]", "vrf": "RED"}, {"path": "config.vrfs[2]", "vrf": "BLUE"}]


def test_stored_vrf_entries_must_own_each_vrf_neighbor_and_name_only_written_entries(callback):  # noqa: F811
    from ansible_collections.converg.verify.plugins.plugin_utils import adapters

    adapter = adapters.for_action(HOSTS["eos"][1])
    fields = adapter.extract(ORPHAN_ARGS)
    assert adapter.invalid_fields(fields) == ()
    blue, red = fields["vrf_entries"]
    forged = {
        "orphan-and-phantom": ORPHAN_ENTRIES,
        # The RED neighbor's entry path is missing from the mapping.
        "orphan-neighbor": [{**blue, "vrf": "RED"}, {"path": "config.vrfs[2]", "vrf": "BLUE"}],
        # A slot the task never wrote replaces a written one.
        "phantom-slot": [{**blue, "path": "config.vrfs[2]"}, red],
        # The neighbor's path names no entry of the VRF list.
        "neighbor-elsewhere": None,
    }
    for name, entries in forged.items():
        case = {**fields, "vrf_entries": entries} if entries is not None else {**fields, "neighbors": [
            fields["neighbors"][0], {**fields["neighbors"][1], "path": "config.neighbor[1]"}]}
        assert adapter.invalid_fields(case) == ("config.vrfs",), name
    # Through the plan: the forged record is refused, so its RED claim never verifies the BLUE name leaf.
    (record,) = captured(callback, [("eos-01", HOSTS["eos"][1], ORPHAN_ARGS)])
    honest = planning.build_plan([record], HOSTVARS)
    assert task_rows(honest, 1)["config.vrfs[0].vrf"] == ("unclaimed", SCOPE)
    assert task_rows(honest, 1)["config.vrfs[1].vrf"] == ("verified", None)
    forged_record = {**record, "fields": {**record["fields"], "vrf_entries": ORPHAN_ENTRIES}}
    plan = planning.build_plan([forged_record], HOSTVARS)
    assert task_rows(plan, 1)["config.vrfs[0].vrf"][0] != "verified"


def test_two_empty_vrf_entries_that_another_task_claims_both_stay_verified(callback):  # noqa: F811
    red_9 = {"vrf": "RED", "neighbor": [{"neighbor_address": "10.2.0.9", "remote_as": "65029"}]}
    plan = checked(callback, [eos_vrfs({"vrf": "BLUE"}, {"vrf": "RED"}, neighbors=[PLAIN]), eos_vrfs(BLUE_9, red_9)])
    rows = task_rows(plan, 1)
    assert (rows["config.vrfs[0].vrf"], rows["config.vrfs[1].vrf"]) == (("verified", None),) * 2


# On cisco.ios 11.4.2 the module drops a later neighbor's plain `neighbor X shutdown` when another
# neighbor entry of the same task does not set `shutdown.set` true while the device has it shut
# down (measured offline, hand-written running configuration). So a plain shutdown clears a
# graceful one only when every other neighbor entry of its task, claimed or not, wrote
# `shutdown.set: true`. Otherwise the graceful line may stay and no session claim is made.
A_DOWN = {**NAMED_2, "shutdown": {"set": True}}
A_UP = {**NAMED_2, "shutdown": {"set": False}}
B9 = {"neighbor_address": "10.0.0.9", "remote_as": "65009"}
B_GRACE = {**B9, "shutdown": {"set": True, "graceful": 600}}
B_DOWN, B_UP = {**B9, "shutdown": {"set": True}}, {**B9, "shutdown": {"set": False}}
T1 = ios(A_DOWN, B_GRACE)
T3 = ios(B_UP)
# Each case: the tasks, and the reason of each later 10.0.0.9 shutdown leaf. A later task's
# `set: false` writes over the second task's `set: true`, so that leaf is superseded.
LATER_SET_FALSE = {(2, 1): SUPERSEDED, (3, 0): GRACEFUL}
PLAIN_KEPT = {
    "chain": ([T1, ios(A_UP, B_DOWN), T3], LATER_SET_FALSE),
    "prefix": ([T1, ios(A_UP, B_DOWN)], {(2, 1): GRACEFUL}),
    "reverse-entries": ([T1, ios(B_DOWN, A_UP)], {(2, 0): GRACEFUL}),
    "replaced-remote-only": ([T1, ios(NAMED_2, B_DOWN, state="replaced"), T3], LATER_SET_FALSE),
    "replaced-member": ([T1, ios(MEMBER, B_DOWN, state="replaced"), T3], LATER_SET_FALSE),
    "replaced-graceful-without-set": (
        [T1, ios({"neighbor_address": "10.0.0.2", "shutdown": {"graceful": 300}}, B_DOWN, state="replaced"), T3],
        LATER_SET_FALSE),
    "group-entry": ([T1, ios({"neighbor_address": "PG1", "remote_as": "65010"}, B_DOWN), T3], LATER_SET_FALSE),
    "group-entry-alone": ([T1, ios({"neighbor_address": "PG1", "remote_as": "65010"}, B_DOWN)], {(2, 1): GRACEFUL}),
}


def _without_session_of_9(plan):
    return [item for item in obligations(plan) if not _session_claim(item, "10.0.0.9")]


@pytest.mark.parametrize("case", sorted(PLAIN_KEPT))
def test_a_plain_shutdown_beside_an_entry_not_shut_keeps_the_graceful_shutdown(callback, case):  # noqa: F811
    items, reasons = PLAIN_KEPT[case]
    plan = checked(callback, items)
    without = checked(callback, [ios(A_DOWN), *items[1:]])
    assert obligations(plan) == _without_session_of_9(without)
    assert [(item.kind, dict(item.expected)) for item in plan.obligations if item.peer == "10.0.0.9"] == [
        (bgp.NEIGHBOR_CONFIGURED, {"remote_as": 65009})]
    for sequence in range(2, len(items) + 1):
        for index, neighbor in enumerate(items[sequence - 1][2]["config"]["neighbors"]):
            if neighbor["neighbor_address"] != "10.0.0.9":
                continue
            prefix = f"config.neighbors[{index}]"
            expected = {f"{prefix}.neighbor_address": ("verified", None), f"{prefix}.remote_as": ("verified", None),
                        f"{prefix}.shutdown.set": ("unclaimed", reasons[sequence, index])}
            assert entry_coverage(plan, sequence, prefix) == expected, (sequence, prefix)


@pytest.mark.parametrize("second", [ios(A_DOWN, B_DOWN), ios(B_DOWN, A_DOWN), ios(B_DOWN),
                                    ios({"neighbor_address": "PG1", "remote_as": "65010", "shutdown": {"set": True}},
                                        B_DOWN),
                                    ios({**NAMED_2, "shutdown": {"set": True, "graceful": 300}}, B_DOWN)],
                         ids=["both-shut", "both-shut-reversed", "alone", "group-shut", "graceful-with-set"])
def test_a_plain_shutdown_whose_task_shuts_every_entry_clears_the_graceful_shutdown(callback, second):  # noqa: F811
    plan = checked(callback, [T1, second])
    assert [item.kind for item in plan.obligations if item.peer == "10.0.0.9"] == [
        bgp.NEIGHBOR_CONFIGURED, bgp.SESSION_ADMIN_DOWN]
    index = next(number for number, neighbor in enumerate(second[2]["config"]["neighbors"])
                 if neighbor["neighbor_address"] == "10.0.0.9")
    assert set(entry_coverage(plan, 2, f"config.neighbors[{index}]").values()) == {("verified", None)}


def test_an_eos_shutdown_beside_an_enabled_entry_keeps_its_admin_down_claim(callback):  # noqa: F811
    plan = checked(callback, [global_task("eos", {**NAMED_2, "shutdown": False}, {**B9, "shutdown": True})])
    assert [item.kind for item in plan.obligations if item.peer == "10.0.0.9"] == [
        bgp.NEIGHBOR_CONFIGURED, bgp.SESSION_ADMIN_DOWN]


def test_an_address_family_task_without_any_activation_stays_unsupported_beside_another_claim(callback):  # noqa: F811
    plan = checked(callback, [global_task("eos", NAMED_2), ("eos-01", EOS_AF, af_args(WEIGHT2))])
    assert set(task_rows(plan, 2).values()) == {("unclaimed", SCOPE)}


@pytest.mark.parametrize("vendor", ["ios", "eos"])
def test_a_retired_entry_keeps_the_reason_of_a_leaf_it_never_claimed(callback, vendor):  # noqa: F811
    key = HOSTS[vendor][2]
    plan = checked(callback, [global_task(vendor, {**NAMED_2, "description": "uplink"}),
                              global_task(vendor, PLAIN, state="replaced")])
    assert entry_coverage(plan, 1, f"config.{key}[0]") == {
        f"config.{key}[0].neighbor_address": ("unclaimed", SUPERSEDED),
        f"config.{key}[0].remote_as": ("unclaimed", SUPERSEDED),
        f"config.{key}[0].description": ("unclaimed", "no_admission_for_leaf")}
