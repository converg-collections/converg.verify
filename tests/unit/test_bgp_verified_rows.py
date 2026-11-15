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
    assert entry_coverage(plan, 1, prefix) == {
        f"{prefix}.peer": ("unclaimed", NO_ACTIVATION), f"{prefix}.weight": ("unclaimed", "no_admission_for_leaf")}
    same_claims(plan, without)
    assert outside(plan, {1: (prefix,)}) == outside(without, {})
    # An entry without activate, alone in its task, leaves the task with no claim.
    alone = checked(callback, [global_task("ios", PLAIN), ("eos-01", EOS_AF, af_args(WEIGHT2))])
    assert set(task_rows(alone, 2).values()) == {("unclaimed", SCOPE)}


@pytest.mark.parametrize("cover", ["remote-as", "activation"])
def test_an_entry_without_activate_stays_verified_when_another_claim_names_the_peer(callback, cover):  # noqa: F811
    other = (global_task("eos", NAMED_2) if cover == "remote-as"
             else ("eos-01", EOS_AF, af_args({"peer": "10.0.0.2", "activate": True})))
    plan = checked(callback, [other, ("eos-01", EOS_AF, af_args(ACT8, WEIGHT2))])
    assert entry_coverage(plan, 2, "config.address_family[0].neighbor[1]")[
        "config.address_family[0].neighbor[1].peer"] == ("verified", None)
    kinds = {item.kind for item in plan.obligations if item.peer == "10.0.0.2" and item.cell == bgp.CELL}
    assert kinds == ({bgp.NEIGHBOR_CONFIGURED, bgp.SESSION_ESTABLISHED} if cover == "remote-as"
                     else {bgp.NEIGHBOR_ACTIVATED})


# R2: a merged EOS task whose VRF entries carry no claim.
VRF_MEMBER = {"vrf": "BLUE", "neighbor": [{"neighbor_address": "10.1.0.2", "peer_group": "PGV"}]}


@pytest.mark.parametrize("vrf", [VRF_MEMBER, {"vrf": "BLUE", "neighbor": []}, {"vrf": "BLUE"}],
                         ids=["member-only", "empty", "bare"])
def test_a_merged_vrf_carrier_without_a_claim_is_not_verified(callback, vrf):  # noqa: F811
    plan = checked(callback, [global_task("ios", PLAIN), eos_vrfs(vrf)])
    ios_only = checked(callback, [global_task("ios", PLAIN)])
    same_claims(plan, ios_only)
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
    rows = task_rows(plan, 1)
    assert rows["config.vrfs[0].vrf"] == ("unclaimed", SCOPE)
    assert {state for path, state in rows.items() if path != "config.vrfs[0].vrf"} == {("verified", None)}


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
    assert (rows[None], rows["config.as_number"], rows["state"]) == (("verified", None),) * 3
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
    earlier = entry_coverage(plan, 1, f"config.{key}[0]")
    assert earlier[f"config.{key}[0].neighbor_address"] == ("verified", None)
    assert earlier[f"config.{key}[0].{LEAF[vendor]}"] == (
        ("verified", None) if first == second else ("unclaimed", SUPERSEDED))
    assert set(entry_coverage(plan, 2, f"config.{key}[0]").values()) == {("verified", None)}


def test_a_shutdown_reset_by_a_later_rewrite_is_superseded(callback):  # noqa: F811
    plan = checked(callback, [ios({**NAMED_2, "shutdown": {"set": True}}), ios(NAMED_2, state="replaced")])
    assert entry_coverage(plan, 1, "config.neighbors[0]") == {
        "config.neighbors[0].neighbor_address": ("verified", None),
        "config.neighbors[0].remote_as": ("verified", None),
        "config.neighbors[0].shutdown.set": ("unclaimed", SUPERSEDED)}


def test_an_overwritten_activation_is_superseded(callback):  # noqa: F811
    tasks = [("eos-01", EOS_AF, af_args({"peer": "10.0.0.2", "activate": value})) for value in (True, False)]
    plan = checked(callback, tasks)
    assert entry_coverage(plan, 1, "config.address_family[0].neighbor[0]") == {
        "config.address_family[0].neighbor[0].peer": ("verified", None),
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
    same_claims(plan, without)
    assert not any(item.peer == "10.0.0.2" for item in plan.obligations)
    found = entry_coverage(plan, 1, "config.neighbors[1]")
    assert found.pop("config.neighbors[1].shutdown.graceful") == ("unclaimed", "no_admission_for_leaf")
    assert set(found.values()) == {("unclaimed", GRACEFUL)}
    # The subject stays named, so a rewrite never claims it absent.
    rewrite = checked(callback, [ios(PLAIN, state="replaced"), ios(entry)])
    (absence,) = [item for item in rewrite.obligations if item.kind == bgp.NEIGHBOR_UNNAMED_ABSENT]
    assert absence.expected["named"] == ("10.0.0.2", "10.0.0.9")


def test_a_graceful_setting_with_shutdown_false_is_an_ordinary_enabled_neighbor(callback):  # noqa: F811
    plan = checked(callback, [ios({**NAMED_2, "shutdown": {"set": False, "graceful": 600}})])
    assert {item.kind for item in plan.obligations if item.peer == "10.0.0.2"} == {
        bgp.NEIGHBOR_CONFIGURED, bgp.SESSION_ESTABLISHED}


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
