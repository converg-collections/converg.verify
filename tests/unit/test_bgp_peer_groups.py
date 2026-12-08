"""Peer group members and group entries are named as not verified and never void the rest of a run.

A member without a remote AS is an IP neighbor with `peer_group` and no `remote_as`. A group
entry is an entry whose `neighbor_address` (or address family `peer`) is a peer group name.
converg does not verify either yet. Each case compares the plan with and without the entry:
everything outside the entry keeps its obligations, reads, intents and coverage.
"""
import json
from types import SimpleNamespace

import pytest
import vendor_shapes
from ansible_collections.converg.verify.plugins.plugin_utils import (
    adapters,
    deciding,
    planning,
    spool,
)
from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp
from test_bgp_replaced import FIXTURES, commands, observe, plan_for
from test_capture_arguments import callback, capture_route, records, spool_text  # noqa: F401
from test_deciding import action, decided_run, enforce_action

IOS, EOS = "cisco.ios.ios_bgp_global", "arista.eos.eos_bgp_global"
EOS_AF, L3 = "arista.eos.eos_bgp_address_family", "cisco.ios.ios_l3_interfaces"
HOSTS = {"ios": ("ios-01", IOS, "neighbors"), "eos": ("eos-01", EOS, "neighbor")}
HOSTVARS = {"ios-01": {"ansible_network_os": "cisco.ios.ios"}, "eos-01": {"ansible_network_os": "arista.eos.eos"},
            "localhost": {}}
MEMBER_REASON, GROUP_REASON = "remote_as_from_peer_group", "peer_group_entry"
PLAIN = {"neighbor_address": "10.0.0.9", "remote_as": "65009"}
MEMBER = {"neighbor_address": "10.0.0.2", "peer_group": "PG1"}
GROUP = {"ios": {"neighbor_address": "PG1", "remote_as": "65010"},
         "eos": {"neighbor_address": "PG1", "peer_group": "PG1", "remote_as": "65010"}}
AS_NUMBER = {"ios": "65001", "eos": "65002"}


class Host:
    def __init__(self, name):
        self.name = name

    def get_name(self):
        return self.name


def _result(action_name, args, host):
    task = SimpleNamespace(action=action_name, resolved_action=action_name, name="a task",
                           _uuid=f"uuid-{action_name}-{host}", get_path=lambda: "playbook.yml:10",
                           delegate_to=None, no_log=False, check_mode=False, loop=None, args=args)
    return SimpleNamespace(host=Host(host), task=task, task_name="a task", result={"changed": True})


def global_args(vendor, *neighbors, state="merged", vrfs=None):
    """bgp_global arguments, checked against the installed vendor argument spec."""
    config = {"as_number": AS_NUMBER[vendor], HOSTS[vendor][2]: [dict(item) for item in neighbors]}
    if vrfs is not None:
        config["vrfs"] = vrfs
    args = {"config": config, "state": state}
    (vendor_shapes.ios_args if vendor == "ios" else vendor_shapes.eos_args)(json.loads(json.dumps(args)))
    return args


def af_args(*entries):
    args = {"config": {"as_number": "65002", "address_family": [{"afi": "ipv4", "neighbor": list(entries)}]},
            "state": "merged"}
    vendor_shapes.eos_af_args(json.loads(json.dumps(args)))
    return args


def global_task(vendor, *neighbors, **options):
    host, action_name, _key = HOSTS[vendor]
    return host, action_name, global_args(vendor, *neighbors, **options)


L3_TASK = ("ios-01", L3, {"config": [{"name": "Loopback101", "ipv4": [{"address": "10.1.1.1/24"}]}],
                          "state": "merged"})


def captured(cb, items):
    """Record each task through the real capture callback; number the records from one."""
    start = len(records())
    for host, action_name, args in items:
        cb.v2_runner_on_ok(_result(action_name, args, host))
    found = records()[start:]
    assert [item["args_available"] for item in found] == [True] * len(items)
    return [{**item, "sequence": number} for number, item in enumerate(found, 1)]


def legacy_withdrawals(plan, sequence):
    """Read the earlier BGP hook for this task and the real plan's final intents."""
    from ansible_collections.converg.verify.plugins.plugin_utils.records import CapturedTask

    record = next(item["task"] for item in plan.proof["source"]["records"] if item["sequence"] == sequence)
    task = CapturedTask.from_dict(planning._normalize({**record, "sequence": sequence}))
    rows = adapters.for_action(task.action).withdrawn_rows(task, plan.intents)
    return {path: reason for number, path, reason in rows if number == sequence}


def plan_of(cb, items):
    return planning.build_plan(captured(cb, items), HOSTVARS)


def under(item, entries):
    return item["path"] is not None and any(
        item["path"].startswith(f"{prefix}.") for prefix in entries.get(item["sequence"], ()))


def outside(plan, entries, *, tasks=()):
    """Coverage outside the given entries, keyed by sequence; task records of `tasks` are left out."""
    return [item for item in plan.coverage if not under(item, entries)
            and not (item["sequence"] in tasks and item["path"] is None)]


def entry_coverage(plan, sequence, prefix):
    return {item["path"]: (item["disposition"], item["reason"]) for item in plan.coverage
            if item["sequence"] == sequence and under(item, {sequence: (prefix,)})}


def obligations(plan):
    return [item.to_dict() for item in plan.obligations]


def reads(plan):
    return [item.to_dict() for item in plan.reads]


def intents(plan, skip=()):
    return [item.to_dict() for item in plan.intents if (item.device, item.peer) not in skip]


def expect_group_state(rows, sequence):
    return [{**row, "disposition": "unclaimed", "reason": MEMBER_REASON}
            if (row["sequence"], row["path"]) == (sequence, "state") else row for row in rows]


def assert_same_outside(with_entry, without, entries, *, skip=(), tasks=(), group_state=None):
    assert with_entry.problems == without.problems == []
    assert obligations(with_entry) == obligations(without)
    assert reads(with_entry) == reads(without)
    assert intents(with_entry, skip) == intents(without)
    expected = outside(without, {}, tasks=tasks)
    assert outside(with_entry, entries, tasks=tasks) == expect_group_state(expected, group_state)


def leaves(prefix, *names):
    return {f"{prefix}.{name}" for name in names}


def reasons(plan, sequence, prefix, reason):
    found = entry_coverage(plan, sequence, prefix)
    assert found, f"no coverage under {prefix}"
    assert set(found.values()) == {("unclaimed", reason)}, found
    return set(found)


BASES = {
    "one-device-ios": ([global_task("ios", PLAIN)], "ios"),
    "one-device-eos": ([global_task("eos", PLAIN)], "eos"),
    "two-devices": ([global_task("ios", PLAIN)], "eos"),
    "two-devices-reversed": ([global_task("eos", PLAIN)], "ios"),
    "two-devices-and-l3-interfaces": ([global_task("ios", PLAIN), L3_TASK], "eos"),
}


@pytest.mark.parametrize("case", sorted(BASES))
def test_member_only_task_leaves_every_other_claim_of_the_run(callback, case):  # noqa: F811
    base, vendor = BASES[case]
    member_task = global_task(vendor, MEMBER)
    with_member = plan_of(callback, [*base, member_task])
    without = plan_of(callback, [*base, global_task(vendor)])
    sequence, key = len(base) + 1, HOSTS[vendor][2]
    prefix = f"config.{key}[0]"
    assert obligations(with_member), "the rest of the run keeps its claims"
    assert_same_outside(with_member, without, {sequence: (prefix,)}, skip={(HOSTS[vendor][0], "10.0.0.2")},
                        tasks=(sequence,))
    assert reasons(with_member, sequence, prefix, MEMBER_REASON) == leaves(prefix, "neighbor_address", "peer_group")
    assert not any(item.peer == "10.0.0.2" for item in with_member.obligations)
    # The member stays named for the run, but its task claims nothing, so its task row says so.
    task = [item for item in with_member.coverage if item["sequence"] == sequence and item["path"] is None]
    assert [(item["disposition"], item["reason"]) for item in task] == [("unclaimed", "no_subject_in_scope")]
    others = {item["path"]: item["reason"] for item in with_member.coverage
              if item["sequence"] == sequence and item["path"] and not under(item, {sequence: (prefix,)})}
    assert others == {"config.as_number": "no_subject_in_scope", "state": "no_subject_in_scope"}
    assert [(item["disposition"], item["reason"]) for item in without.coverage
            if item["sequence"] == sequence and item["path"] is None] == [("unclaimed", "no_subject_in_scope")]


@pytest.mark.parametrize("vendor", ["ios", "eos"])
@pytest.mark.parametrize("shutdown", [None, False, True], ids=["no-shutdown", "enabled", "shut"])
def test_member_beside_a_plain_neighbor_is_named_and_claims_nothing(callback, vendor, shutdown):  # noqa: F811
    member = dict(MEMBER)
    if shutdown is not None:
        member["shutdown"] = {"set": shutdown} if vendor == "ios" else shutdown
    with_member = plan_of(callback, [global_task(vendor, PLAIN, member)])
    without = plan_of(callback, [global_task(vendor, PLAIN)])
    prefix = f"config.{HOSTS[vendor][2]}[1]"
    assert_same_outside(with_member, without, {1: (prefix,)}, skip={(HOSTS[vendor][0], "10.0.0.2")}, group_state=1)
    written = ("neighbor_address", "peer_group") + (() if shutdown is None else (
        ("shutdown.set",) if vendor == "ios" else ("shutdown",)))
    assert reasons(with_member, 1, prefix, MEMBER_REASON) == leaves(prefix, *written)
    (member_intent,) = [item for item in with_member.intents if item.peer == "10.0.0.2"]
    assert {(a.attribute, a.value) for a in member_intent.assertions} == {
        ("present", True), ("remote_as_from_peer_group", True)}


@pytest.mark.parametrize("vendor", ["ios", "eos"])
@pytest.mark.parametrize("earlier_device", [False, True], ids=["alone", "after-another-device"])
def test_group_entry_keeps_the_plain_neighbors_of_its_task(callback, vendor, earlier_device):  # noqa: F811
    other = [global_task("ios" if vendor == "eos" else "eos", PLAIN)] if earlier_device else []
    plain = {"neighbor_address": "10.0.0.8", "remote_as": "65008"}
    with_group = plan_of(callback, [*other, global_task(vendor, plain, GROUP[vendor])])
    without = plan_of(callback, [*other, global_task(vendor, plain)])
    sequence = len(other) + 1
    prefix = f"config.{HOSTS[vendor][2]}[1]"
    assert_same_outside(with_group, without, {sequence: (prefix,)})
    written = ("neighbor_address", "remote_as") + (("peer_group",) if vendor == "eos" else ())
    assert reasons(with_group, sequence, prefix, GROUP_REASON) == leaves(prefix, *written)
    assert {item.peer for item in with_group.obligations if item.peer} == {"10.0.0.8"} | (
        {"10.0.0.9"} if earlier_device else set())


@pytest.mark.parametrize("vendor", ["ios", "eos"])
def test_group_entry_and_member_beside_a_plain_neighbor(callback, vendor):  # noqa: F811
    with_entries = plan_of(callback, [global_task(vendor, PLAIN, GROUP[vendor], MEMBER)])
    without = plan_of(callback, [global_task(vendor, PLAIN)])
    key = HOSTS[vendor][2]
    group, member = f"config.{key}[1]", f"config.{key}[2]"
    assert_same_outside(with_entries, without, {1: (group, member)}, skip={(HOSTS[vendor][0], "10.0.0.2")}, group_state=1)
    reasons(with_entries, 1, group, GROUP_REASON)
    reasons(with_entries, 1, member, MEMBER_REASON)


def test_group_entry_task_then_member_task_claims_nothing_and_raises_nothing(callback):  # noqa: F811
    plan = plan_of(callback, [global_task("ios", GROUP["ios"]), global_task("ios", MEMBER)])
    assert plan.problems == [] and plan.obligations == []
    reasons(plan, 1, "config.neighbors[0]", GROUP_REASON)
    reasons(plan, 2, "config.neighbors[0]", MEMBER_REASON)
    assert [(item["sequence"], item["disposition"], item["reason"]) for item in plan.coverage
            if item["path"] is None] == [(1, "unclaimed", "no_subject_in_scope"), (2, "unclaimed", "no_subject_in_scope")]


VRF_PLAIN = {"neighbor_address": "10.1.0.9", "remote_as": "65029"}
VRF_MEMBER = {"neighbor_address": "10.1.0.2", "peer_group": "PGV"}
VRF_GROUP = {"neighbor_address": "PGV", "peer_group": "PGV", "remote_as": "65020"}


def test_eos_vrf_member_and_group_keep_the_other_vrf_and_default_claims(callback):  # noqa: F811
    with_entries = plan_of(callback, [global_task("eos", PLAIN, vrfs=[
        {"vrf": "BLUE", "neighbor": [VRF_PLAIN, VRF_GROUP, VRF_MEMBER]}])])
    without = plan_of(callback, [global_task("eos", PLAIN, vrfs=[{"vrf": "BLUE", "neighbor": [VRF_PLAIN]}])])
    group, member = "config.vrfs[0].neighbor[1]", "config.vrfs[0].neighbor[2]"
    assert_same_outside(with_entries, without, {1: (group, member)}, skip={("eos-01", "10.1.0.2")}, group_state=1)
    assert reasons(with_entries, 1, group, GROUP_REASON) == leaves(group, "neighbor_address", "peer_group",
                                                                   "remote_as")
    assert reasons(with_entries, 1, member, MEMBER_REASON) == leaves(member, "neighbor_address", "peer_group")
    assert {(item.peer, item.cell.to_dict()["vrf"]) for item in with_entries.obligations if item.peer} == {
        ("10.0.0.9", "default"), ("10.1.0.9", "BLUE")}


def test_eos_vrf_member_only_claims_nothing_and_says_so(callback):  # noqa: F811
    with_member = plan_of(callback, [global_task("eos", vrfs=[{"vrf": "BLUE", "neighbor": [VRF_MEMBER]}])])
    without = plan_of(callback, [global_task("eos", vrfs=[{"vrf": "BLUE", "neighbor": []}])])
    member = "config.vrfs[0].neighbor[0]"
    assert_same_outside(with_member, without, {1: (member,)}, skip={("eos-01", "10.1.0.2")})
    reasons(with_member, 1, member, MEMBER_REASON)
    # The VRF carrier derives no obligation, so no other row of the task is verified either.
    assert with_member.obligations == without.obligations == []
    for plan in (with_member, without):
        assert legacy_withdrawals(plan, 1)["config.as_number"] == "no_subject_in_scope"
        rows = {path: state for path, state in task_rows(plan, 1).items()
                if path is None or not path.startswith(f"{member}.")}
        assert rows == {None: ("unclaimed", "no_subject_in_scope"),
                        "config.as_number": ("unclaimed", "no_subject_in_scope"),
                        "config.vrfs[0].vrf": ("unclaimed", "no_subject_in_scope"),
                        "state": ("unclaimed", "no_subject_in_scope")}


def test_eos_address_family_group_entry_keeps_the_other_activation(callback):  # noqa: F811
    member = {"peer": "10.0.0.2", "activate": True}
    with_group = plan_of(callback, [("eos-01", EOS_AF, af_args(member, {"peer": "PG1", "activate": True}))])
    without = plan_of(callback, [("eos-01", EOS_AF, af_args(member))])
    prefix = "config.address_family[0].neighbor[1]"
    assert_same_outside(with_group, without, {1: (prefix,)})
    assert reasons(with_group, 1, prefix, GROUP_REASON) == leaves(prefix, "activate", "peer")
    assert [item.kind for item in with_group.obligations] == [bgp.PROCESS_PRESENT, bgp.NEIGHBOR_ACTIVATED]


def test_eos_address_family_task_naming_only_a_group_keeps_an_earlier_global_task(callback):  # noqa: F811
    earlier = global_task("eos", PLAIN)
    with_group = plan_of(callback, [earlier, ("eos-01", EOS_AF, af_args({"peer": "PG1", "activate": True}))])
    without = plan_of(callback, [earlier, ("eos-01", EOS_AF, af_args())])
    prefix = "config.address_family[0].neighbor[0]"
    assert_same_outside(with_group, without, {2: (prefix,)})
    reasons(with_group, 2, prefix, GROUP_REASON)


def _declaration_supported():
    from ansible_collections.cisco.ios.plugins.module_utils.network.ios.argspec.bgp_global.bgp_global import (
        Bgp_globalArgs,
    )
    return "peer_group_declaration" in Bgp_globalArgs.argument_spec["config"]["options"]["neighbors"]["options"]


DECLARED = {True: {"neighbor_address": "PG1", "peer_group_declaration": True, "remote_as": "65010"},
            False: {"neighbor_address": "PG2", "peer_group_declaration": False}}


@pytest.mark.parametrize("declaration", [True, False], ids=["declared", "declaration-removed"])
def test_ios_peer_group_declaration_entry(callback, declaration):  # noqa: F811
    entry = DECLARED[declaration]
    if not _declaration_supported():
        # cisco.ios 11.4.2 has no such option: the argument spec rejects the task as a whole.
        with pytest.raises(ValueError, match="peer_group_declaration"):
            vendor_shapes.ios_args({"config": {"as_number": "65001", "neighbors": [PLAIN, entry]},
                                    "state": "merged"})
        start = len(records())
        callback.v2_runner_on_ok(_result(IOS, {"config": {"as_number": "65001", "neighbors": [PLAIN, entry]},
                                               "state": "merged"}, "ios-01"))
        (record,) = records()[start:]
        assert record["args_available"] is False
        plan = planning.build_plan([{**record, "sequence": 1}], HOSTVARS)
        assert [(item["path"], item["reason"]) for item in plan.coverage] == [(None, "arguments_withheld")]
        return
    with_entry = plan_of(callback, [global_task("ios", PLAIN, entry)])
    without = plan_of(callback, [global_task("ios", PLAIN)])
    prefix = "config.neighbors[1]"
    assert_same_outside(with_entry, without, {1: (prefix,)})
    assert reasons(with_entry, 1, prefix, GROUP_REASON) == leaves(prefix, *sorted(entry))


@pytest.mark.parametrize("vendor", ["ios", "eos"])
def test_replaced_member_stays_named_with_no_claim_and_no_reset(callback, vendor):  # noqa: F811
    host, action_name, key = HOSTS[vendor]
    with_member = plan_of(callback, [global_task(vendor, PLAIN, MEMBER, state="replaced")])
    without = plan_of(callback, [global_task(vendor, PLAIN, state="replaced")])
    (absence,) = [item for item in with_member.obligations if item.kind == bgp.NEIGHBOR_UNNAMED_ABSENT]
    assert absence.expected["named"] == ("10.0.0.2", "10.0.0.9")
    assert not any(item.peer == "10.0.0.2" for item in with_member.obligations)
    (unnamed_without,) = [item for item in without.obligations if item.kind == bgp.NEIGHBOR_UNNAMED_ABSENT]
    assert unnamed_without.expected["named"] == ("10.0.0.9",)
    rest = [item for item in obligations(with_member) if item["kind"] != bgp.NEIGHBOR_UNNAMED_ABSENT]
    assert rest == [item for item in obligations(without) if item["kind"] != bgp.NEIGHBOR_UNNAMED_ABSENT]
    assert [item["read"] for item in reads(with_member)] == [item["read"] for item in reads(without)]
    prefix = f"config.{key}[1]"
    assert outside(with_member, {1: (prefix,)}) == expect_group_state(outside(without, {}), 1)
    reasons(with_member, 1, prefix, MEMBER_REASON)
    # The member resets nothing: no platform default fill and no reset gap is about it.
    (member_intent,) = [item for item in with_member.intents if item.peer == "10.0.0.2"]
    adapter = adapters.for_action(action_name)
    assert (member_intent.state, member_intent.resets, member_intent.block) == ("replaced", frozenset(),
                                                                                  adapter.block)
    assert {a.polarity for a in member_intent.assertions} == {c.Polarity.ASSERTED}
    assert intents(with_member, {(host, "10.0.0.2")}) == intents(without)


@pytest.mark.parametrize("vendor", ["ios", "eos"])
def test_replaced_member_after_a_plain_claim_on_the_same_neighbor_claims_nothing(callback, vendor):  # noqa: F811
    earlier = global_task(vendor, {"neighbor_address": "10.0.0.2", "remote_as": "65002"}, PLAIN)
    plan = plan_of(callback, [earlier, global_task(vendor, PLAIN, MEMBER, state="replaced")])
    assert plan.problems == []
    (absence,) = [item for item in plan.obligations if item.kind == bgp.NEIGHBOR_UNNAMED_ABSENT]
    assert absence.expected["named"] == ("10.0.0.2", "10.0.0.9")
    assert not any(item.peer == "10.0.0.2" for item in plan.obligations)
    assert {item.peer for item in plan.obligations if item.peer} == {"10.0.0.9"}


@pytest.mark.parametrize("vendor", ["ios", "eos"])
def test_replaced_group_entry_changes_nothing_in_the_absence_claim(callback, vendor):  # noqa: F811
    with_group = plan_of(callback, [global_task(vendor, PLAIN, GROUP[vendor], state="replaced")])
    without = plan_of(callback, [global_task(vendor, PLAIN, state="replaced")])
    prefix = f"config.{HOSTS[vendor][2]}[1]"
    assert_same_outside(with_group, without, {1: (prefix,)})
    reasons(with_group, 1, prefix, GROUP_REASON)


@pytest.mark.parametrize("vendor", ["ios", "eos"])
def test_a_merged_member_from_another_task_is_never_claimed_absent(callback, vendor):  # noqa: F811
    plan = plan_of(callback, [global_task(vendor, PLAIN, state="replaced"), global_task(vendor, MEMBER)])
    (absence,) = [item for item in plan.obligations if item.kind == bgp.NEIGHBOR_UNNAMED_ABSENT]
    assert absence.expected["named"] == ("10.0.0.2", "10.0.0.9")


@pytest.mark.parametrize("vendor", ["ios", "eos"])
@pytest.mark.parametrize("only", ["member", "group"])
def test_a_run_of_unverified_entries_alone_has_no_verifiable_intent(callback, vendor, only):  # noqa: F811
    entry = MEMBER if only == "member" else GROUP[vendor]
    plan = plan_of(callback, [global_task(vendor, entry)])
    assert plan.obligations == []
    plan.run_id, plan.observation_started_at = "peer-groups", 0
    sealed = {**plan.to_dict(), "digest": plan.digest()}
    decision = deciding.reconcile(sealed, [])
    assert decision.status == "FAIL" and decision.codes == ["NO_VERIFIABLE_INTENT"]
    key, action_name = HOSTS[vendor][2], HOSTS[vendor][1]
    host = HOSTS[vendor][0]
    if only == "member":
        assert plan.problems == []
        assert decision.problems == [("NO_VERIFIABLE_INTENT",
                                      "no obligations were produced, so there is nothing to verify")]
        named = (f"task 1 {action_name} on {host} (no_subject_in_scope), "
                 f"leaf config.as_number of task 1 {action_name} on {host} (no_subject_in_scope), "
                 f"leaf config.{key}[0].neighbor_address of task 1 {action_name} on {host} ({MEMBER_REASON}), "
                 f"leaf config.{key}[0].peer_group of task 1 {action_name} on {host} ({MEMBER_REASON}), "
                 f"leaf state of task 1 {action_name} on {host} (no_subject_in_scope)")
        assert f"1 unclaimed task, 4 unclaimed leaves on 1 device; unclaimed: {named}" in decision.summary
    else:
        assert [code for code, _detail in plan.problems] == ["NO_VERIFIABLE_INTENT"]
        assert all(reason in decision.summary for reason in (GROUP_REASON, "no_subject_in_scope"))
    assert "no_admission_for_leaf" not in decision.summary and "remote_as" not in plan.problems.__repr__()


MARK = "PGMARKER7Q"


def test_group_name_rule_and_invalid_entries():
    rule = bgp.is_group_name
    for name in ("PG1", "TRANSIT", "pg-core.v4_1", "Ethernet1", "a"):
        assert rule(name), name
    for value in ("", " PG1", "PG 1", "PG1\n", "{{ group }}", "PG{{x}}", "10.0.0.2", "010.100.0.2", "10.0.0.256",
                  "2001:DB8::1", "fe80::1%Ethernet1", "1PG", "-PG", "PG/1", "PG:1", "PGé",
                  bgp.WITHHELD, None, 1234, True, ["PG1"]):
        assert not rule(value), value
    adapter = adapters.for_action(IOS)
    for neighbor, invalid in (
            ("not-a-mapping", "config.neighbors[0].neighbor_address"),
            ({"neighbor_address": "PG1", "shutdown": {"set": "maybe"}}, "config.neighbors[0].shutdown"),
            ({"neighbor_address": "PG1", "remote_as": "x-65010"}, "config.neighbors[0].remote_as"),
            ({"neighbor_address": "10.0.0.2", "peer_group": "PG1", "shutdown": {"set": "no"}},
             "config.neighbors[0].shutdown"),
            ({"remote_as": "65010"}, "config.neighbors[0].neighbor_address"),
            ({"neighbor_address": "", "remote_as": "65010"}, "config.neighbors[0].neighbor_address"),
            ({"neighbor_address": "{{ group }}", "remote_as": "65010"}, "config.neighbors[0].neighbor_address"),
            ({"neighbor_address": "PG 1", "remote_as": "65010"}, "config.neighbors[0].neighbor_address"),
            ({"neighbor_address": "PG1\n", "remote_as": "65010"}, "config.neighbors[0].neighbor_address")):
        fields = adapter.extract({"config": {"as_number": "65001", "neighbors": [neighbor]}, "state": "merged"})
        assert adapter.invalid_fields(fields) == (invalid,), neighbor
    # A stored record can never turn a value back into a group entry.
    fields = adapter.extract({"config": {"as_number": "65001", "neighbors": [GROUP["ios"]]}, "state": "merged"})
    assert fields["neighbors"][0] == {"neighbor_address": bgp.WITHHELD, "peer_group_entry": True, "remote_as": "65010"}
    for forged in ({"neighbor_address": "PG1", "peer_group_entry": True},
                   {"neighbor_address": bgp.WITHHELD},
                   {"neighbor_address": bgp.WITHHELD, "peer_group_entry": "yes"},
                   {"neighbor_address": "10.0.0.2", "remote_as_from_peer_group": "yes"},
                   {"neighbor_address": "10.0.0.2", "remote_as": "65002", "remote_as_from_peer_group": True}):
        assert adapter.invalid_fields({**fields, "neighbors": [forged]}), forged


@pytest.mark.parametrize("route", ["rebuilt", "invocation"])
def test_group_name_is_never_stored_and_the_plain_neighbor_is_proven_on_ios(callback, tmp_path, monkeypatch,  # noqa: F811
                                                                            route):
    args = global_args("ios", {"neighbor_address": "10.100.0.2", "remote_as": "65002"},
                       {"neighbor_address": MARK, "remote_as": "65010"},
                       {"neighbor_address": "10.100.0.9", "peer_group": MARK})
    args["config"]["as_number"] = "65001"
    record = capture_route(callback, IOS, args, route)
    assert MARK not in json.dumps(record) and MARK not in spool_text()
    task = {**record, "host": "ios-01", "sequence": 1}
    plan = plan_for(task)
    sealed, fragments, _ = observe(plan, commands(
        "cisco.ios.ios", (FIXTURES / "ios_running_bgp_established.txt").read_text(),
        (FIXTURES / "ios_bgp_summary_established.txt").read_text()))
    decision = deciding.reconcile(sealed, fragments)
    action_name = f"{IOS} on ios-01"
    assert decision.status == "PASS", decision.summary
    assert decision.summary == (
        "3 obligations met on 1 device; scope: 3/3 obligations proven for transcript intent in ipv4 unicast "
        "(default vrf) on 1 device (evidence: certified interval, read); preservation disabled; not covered: "
        "deletions, other cells, other devices; 0 unclaimed tasks, 5 unclaimed leaves on 1 device; unclaimed: "
        f"leaf config.neighbors[1].neighbor_address of task 1 {action_name} ({GROUP_REASON}), "
        f"leaf config.neighbors[1].remote_as of task 1 {action_name} ({GROUP_REASON}), "
        f"leaf config.neighbors[2].neighbor_address of task 1 {action_name} ({MEMBER_REASON}), "
        f"leaf config.neighbors[2].peer_group of task 1 {action_name} ({MEMBER_REASON}), "
        f"leaf state of task 1 {action_name} ({MEMBER_REASON})")
    assert {item.peer for item in plan.obligations} == {"", "10.100.0.2"}
    spool.close_run()
    try:
        (tmp_path / "decide").mkdir()
        run = decided_run(tmp_path / "decide", monkeypatch, sealed, fragments)
        verdict = spool.read_document(run, "verdict")
        assert (verdict["status"], verdict["summary"]) == ("PASS", decision.summary)
        assert action(enforce_action, monkeypatch).run()["converg_status"] == "PASS"
        documents = [path.read_bytes().decode(errors="replace") for path in tmp_path.rglob("*") if path.is_file()]
        assert documents and all(MARK not in text for text in documents)
        assert MARK not in json.dumps(sealed)
    finally:
        spool.close_run()


def test_group_name_is_never_stored_and_a_replaced_member_stays_named_on_eos(callback, tmp_path,  # noqa: F811
                                                                              monkeypatch):
    # SYNTHETIC: eos_peer_group_only.txt keeps 10.9.9.9 configured through a peer group. The
    # task names it as a member without a remote AS, so it is named and never claimed absent.
    args = global_args("eos", {"neighbor_address": "10.100.0.1", "remote_as": "65001"},
                       {"neighbor_address": MARK, "peer_group": MARK, "remote_as": "65010"},
                       {"neighbor_address": "10.9.9.9", "peer_group": MARK}, state="replaced")
    record = capture_route(callback, EOS, args, "rebuilt")
    assert MARK not in json.dumps(record) and MARK not in spool_text()
    plan = plan_for({**record, "host": "eos-01", "sequence": 1})
    (absence,) = [item for item in plan.obligations if item.kind == bgp.NEIGHBOR_UNNAMED_ABSENT]
    assert absence.expected["named"] == ("10.100.0.1", "10.9.9.9")
    sealed, fragments, _ = observe(plan, commands(
        "arista.eos.eos", (FIXTURES / "bgp_config" / "eos_peer_group_only.txt").read_text(),
        (FIXTURES / "eos_bgp_summary_established.json").read_text()))
    decision = deciding.reconcile(sealed, fragments)
    action_name = f"{EOS} on eos-01"
    assert decision.status == "PASS", decision.summary
    assert decision.summary == (
        "5 obligations met on 1 device; scope: 5/5 obligations proven for transcript intent in ipv4 unicast "
        "(default vrf) on 1 device (evidence: read, sampled reads); preservation disabled; not covered: "
        "deletions, other cells, other devices; 0 unclaimed tasks, 8 unclaimed leaves on 1 device; unclaimed: "
        f"leaf config.neighbor[1].neighbor_address of task 1 {action_name} ({GROUP_REASON}), "
        f"leaf config.neighbor[1].peer_group of task 1 {action_name} ({GROUP_REASON}), "
        f"leaf config.neighbor[1].remote_as of task 1 {action_name} ({GROUP_REASON}), "
        f"leaf config.neighbor[2].neighbor_address of task 1 {action_name} ({MEMBER_REASON}), "
        f"leaf config.neighbor[2].peer_group of task 1 {action_name} ({MEMBER_REASON}), "
        "and 3 more; the full list is in the evidence scope ... (the full text is in the evidence file)")
    spool.close_run()
    try:
        (tmp_path / "decide").mkdir()
        run = decided_run(tmp_path / "decide", monkeypatch, sealed, fragments)
        verdict = spool.read_document(run, "verdict")
        assert (verdict["status"], verdict["summary"]) == ("PASS", decision.summary)
        assert [(item["path"], item["reason"]) for item in verdict["scope"]["unclaimed"]][-2:] == [
            ("router_id", "no_platform_default"), ("enabled", "no_platform_default")]
        assert action(enforce_action, monkeypatch).run()["converg_status"] == "PASS"
        documents = [path.read_bytes().decode(errors="replace") for path in tmp_path.rglob("*") if path.is_file()]
        assert documents and all(MARK not in text for text in documents)
    finally:
        spool.close_run()


def test_eos_address_family_group_name_is_never_stored(callback):  # noqa: F811
    records_before = len(records())
    callback.v2_runner_on_ok(_result(EOS_AF, af_args({"peer": MARK, "activate": True},
                                                     {"peer": "10.0.0.2", "activate": True}), "eos-01"))
    (record,) = records()[records_before:]
    assert record["args_available"] and MARK not in json.dumps(record) and MARK not in spool_text()
    plan = planning.build_plan([{**record, "sequence": 1}], HOSTVARS)
    assert MARK not in json.dumps(plan.to_dict())


def test_a_member_alone_reaches_no_rewritten_cell():
    from ansible_collections.converg.verify.plugins.plugin_utils import bindings, engine

    binding = bindings.get("bgp", "cisco.ios.ios")
    member = engine.assert_named(bgp.CATEGORY, binding, c.SubjectKey("ios-01", bgp.CELL, "10.0.0.2"),
                                 {"present": True, "remote_as_from_peer_group": True}, "replaced",
                                 (1,), resets=frozenset(), block=("vrf",))
    # Only a process expression reaches a cell; a member alone adds no claim for its cell.
    assert bgp.omega([member]) == []
    process = engine.assert_named(bgp.CATEGORY, binding, c.SubjectKey("ios-01", bgp.CELL, ""),
                                  {"present": True, "local_as": 65001}, "replaced", (1,),
                                  resets=bgp.PROCESS_RESETS, block=("vrf",))
    found = bgp.omega([process, member])
    assert [(item.kind, item.peer, dict(item.expected)) for item in found] == [
        (bgp.NEIGHBOR_UNNAMED_ABSENT, "", {"named": ("10.0.0.2",)}),
        (bgp.PROCESS_PRESENT, "", {"local_as": 65001})]


# Same neighbor in two tasks: no row for it may say verified once no claim stands behind it.
NO_REMOTE_REASON = "remote_as_not_named"
NAMED_2 = {"neighbor_address": "10.0.0.2", "remote_as": "65002"}


def task_rows(plan, sequence):
    return {item["path"]: (item["disposition"], item["reason"]) for item in plan.coverage
            if item["sequence"] == sequence}


def assert_no_verified_row_without_a_claim(plan, entries, reason):
    """Every row under each named entry is unclaimed with the reason; each task row agrees with its leaves."""
    for sequence, prefixes in entries.items():
        for prefix in prefixes:
            found = entry_coverage(plan, sequence, prefix)
            assert found and set(found.values()) == {("unclaimed", reason)}, (sequence, prefix, found)
    for sequence in {item["sequence"] for item in plan.coverage}:
        rows = task_rows(plan, sequence)
        leaves_verified = any(state == "verified" for path, (state, _r) in rows.items() if path is not None)
        assert (rows[None][0] == "verified") == leaves_verified, (sequence, rows)


@pytest.mark.parametrize("vendor", ["ios", "eos"])
@pytest.mark.parametrize("states", [("merged", "merged"), ("replaced", "merged"), ("merged", "replaced"),
                                    ("replaced", "replaced")], ids="-".join)
@pytest.mark.parametrize("member_first", [False, True], ids=["plain-first", "member-first"])
def test_a_member_on_the_same_address_unlabels_every_task(callback, vendor, states, member_first):  # noqa: F811
    key = HOSTS[vendor][2]
    plain = global_task(vendor, NAMED_2, PLAIN, state=states[0])
    member = global_task(vendor, PLAIN, MEMBER, state=states[1])
    plan = plan_of(callback, [member, plain] if member_first else [plain, member])
    plain_seq, member_seq = (2, 1) if member_first else (1, 2)
    assert legacy_withdrawals(plan, plain_seq)[f"config.{key}[0].remote_as"] == MEMBER_REASON
    assert plan.problems == []
    assert not any(item.peer == "10.0.0.2" for item in plan.obligations)
    assert {item.peer for item in plan.obligations if item.peer} == {"10.0.0.9"}
    for item in plan.obligations:
        if item.kind == bgp.NEIGHBOR_UNNAMED_ABSENT:
            assert item.expected["named"] == ("10.0.0.2", "10.0.0.9")
    assert_no_verified_row_without_a_claim(
        plan, {plain_seq: (f"config.{key}[0]",), member_seq: (f"config.{key}[1]",)}, MEMBER_REASON)
    assert set(entry_coverage(plan, plain_seq, f"config.{key}[1]").values()) == {("verified", None)}


def test_an_eos_vrf_member_leaves_the_default_neighbor_on_the_same_address(callback):  # noqa: F811
    plan = plan_of(callback, [global_task("eos", NAMED_2),
                              global_task("eos", vrfs=[{"vrf": "BLUE", "neighbor": [
                                  {"neighbor_address": "10.0.0.2", "peer_group": "PGV"}]}])])
    assert {(item.kind, item.cell.to_dict()["vrf"]) for item in plan.obligations if item.peer == "10.0.0.2"} == {
        (bgp.NEIGHBOR_CONFIGURED, "default"), (bgp.SESSION_ESTABLISHED, "default")}
    assert set(entry_coverage(plan, 1, "config.neighbor[0]").values()) == {("verified", None)}
    assert set(entry_coverage(plan, 2, "config.vrfs[0].neighbor[0]").values()) == {("unclaimed", MEMBER_REASON)}


def test_an_address_family_activation_on_a_member_address_is_unlabelled(callback):  # noqa: F811
    plan = plan_of(callback, [("eos-01", EOS_AF, af_args({"peer": "10.0.0.2", "activate": True},
                                                         {"peer": "10.0.0.8", "activate": True})),
                              global_task("eos", MEMBER)])
    assert legacy_withdrawals(plan, 1)["config.address_family[0].neighbor[0].activate"] == MEMBER_REASON
    assert [(item.kind, item.peer) for item in plan.obligations if item.peer] == [
        (bgp.NEIGHBOR_ACTIVATED, "10.0.0.8")]
    assert_no_verified_row_without_a_claim(
        plan, {1: ("config.address_family[0].neighbor[0]",), 2: ("config.neighbor[0]",)}, MEMBER_REASON)
    assert set(entry_coverage(plan, 1, "config.address_family[0].neighbor[1]").values()) == {("verified", None)}


def test_a_wrong_remote_as_on_a_member_address_is_never_published_as_verified(callback, tmp_path,  # noqa: F811
                                                                            monkeypatch):
    # The device reports 10.100.0.2 with remote AS 65002. The first task names 65099, so a claim
    # would fail; the second task makes the neighbor a member, so converg claims nothing about it.
    first = global_task("ios", {"neighbor_address": "10.100.0.2", "remote_as": "65099"}, state="replaced")
    second = global_task("ios", {"neighbor_address": "10.100.0.2", "peer_group": "PG1"})
    plan = plan_for(*[{**item, "host": "ios-01"} for item in captured(callback, [first, second])])
    assert [item.kind for item in plan.obligations] == [bgp.NEIGHBOR_UNNAMED_ABSENT, bgp.PROCESS_PRESENT]
    sealed, fragments, _ = observe(plan, commands(
        "cisco.ios.ios", (FIXTURES / "ios_running_bgp_established.txt").read_text(),
        (FIXTURES / "ios_bgp_summary_established.txt").read_text()))
    decision = deciding.reconcile(sealed, fragments)
    task = f"{IOS} on ios-01"
    assert decision.status == "PASS", decision.summary
    assert decision.summary == (
        "2 obligations met on 1 device; scope: 2/2 obligations proven for transcript intent in ipv4 unicast "
        "(default vrf) on 1 device (evidence: read); preservation disabled; not covered: deletions, other "
        "cells, other devices; 1 unclaimed task, 11 unclaimed leaves on 1 device; unclaimed: "
        f"leaf config.neighbors[0].neighbor_address of task 1 {task} ({MEMBER_REASON}), "
        f"leaf config.neighbors[0].remote_as of task 1 {task} ({MEMBER_REASON}), "
        f"leaf state of task 1 {task} ({MEMBER_REASON}), "
        f"task 2 {task} (no_subject_in_scope), "
        f"leaf config.as_number of task 2 {task} (no_subject_in_scope), "
        "and 7 more; the full list is in the evidence scope ... (the full text is in the evidence file)"), decision.summary
    spool.close_run()
    try:
        (tmp_path / "decide").mkdir()
        run = decided_run(tmp_path / "decide", monkeypatch, sealed, fragments)
        verdict = spool.read_document(run, "verdict")
        assert verdict["status"] == "PASS"
        unclaimed = {(item["sequence"], item["path"]): item["reason"] for item in verdict["scope"]["unclaimed"]}
        assert unclaimed[(1, "config.neighbors[0].remote_as")] == MEMBER_REASON
        assert unclaimed[(2, None)] == "no_subject_in_scope"
        evidence = json.loads(next((tmp_path / "decide").rglob("converg-*.json")).read_text())
        rows = [item for item in evidence_coverage(evidence)
                if item["path"] and item["path"].startswith("config.neighbors[0]")]
        assert rows and all(item["disposition"] == "unclaimed" for item in rows)
        assert action(enforce_action, monkeypatch).run()["converg_status"] == "PASS"
    finally:
        spool.close_run()


def evidence_coverage(document):
    """The complete sealed coverage list the evidence file carries."""
    found = []

    def walk(value):
        if isinstance(value, dict):
            if set(value) == {"sequence", "device", "action", "path", "disposition", "reason"}:
                found.append(value)
            else:
                for child in value.values():
                    walk(child)
        elif isinstance(value, list):
            for child in value:
                walk(child)
    walk(document)
    assert found
    return found


SHUT = {"ios": {"neighbor_address": "10.0.0.2", "shutdown": {"set": True}},
        "eos": {"neighbor_address": "10.0.0.2", "shutdown": True}}
# An entry that names neither a remote AS nor a shutdown setting. A shutdown-only entry is
# claimed from its session state (test_bgp_shutdown_only.py).
ADDRESS_ONLY = {"neighbor_address": "10.0.0.2"}


@pytest.mark.parametrize("vendor", ["ios", "eos"])
def test_a_task_naming_only_a_neighbor_without_a_remote_as_claims_nothing(callback, vendor):  # noqa: F811
    key = HOSTS[vendor][2]
    with_entry = plan_of(callback, [global_task(vendor, PLAIN), global_task(vendor, ADDRESS_ONLY)])
    without = plan_of(callback, [global_task(vendor, PLAIN), global_task(vendor)])
    assert with_entry.problems == [] and obligations(with_entry) == obligations(without)
    assert reads(with_entry) == reads(without)
    assert_no_verified_row_without_a_claim(with_entry, {2: (f"config.{key}[0]",)}, NO_REMOTE_REASON)
    rows = task_rows(with_entry, 2)
    assert rows[None] == rows["config.as_number"] == rows["state"] == ("unclaimed", "no_subject_in_scope")
    assert set(task_rows(with_entry, 1).values()) == {("verified", None)}


@pytest.mark.parametrize("vendor", ["ios", "eos"])
@pytest.mark.parametrize("state", ["merged", "replaced"])
def test_a_neighbor_without_a_remote_as_beside_a_plain_one_keeps_the_run(callback, vendor, state):  # noqa: F811
    key = HOSTS[vendor][2]
    with_entry = plan_of(callback, [global_task(vendor, PLAIN, ADDRESS_ONLY, state=state)])
    without = plan_of(callback, [global_task(vendor, PLAIN, state=state)])
    assert with_entry.problems == []
    assert not any(item.peer == "10.0.0.2" for item in with_entry.obligations)
    rest = [item for item in obligations(with_entry) if item["kind"] != bgp.NEIGHBOR_UNNAMED_ABSENT]
    assert rest == [item for item in obligations(without) if item["kind"] != bgp.NEIGHBOR_UNNAMED_ABSENT]
    if state == "replaced":
        (absence,) = [item for item in with_entry.obligations if item.kind == bgp.NEIGHBOR_UNNAMED_ABSENT]
        assert absence.expected["named"] == ("10.0.0.2", "10.0.0.9")
    assert_no_verified_row_without_a_claim(with_entry, {1: (f"config.{key}[1]",)}, NO_REMOTE_REASON)
    assert set(entry_coverage(with_entry, 1, f"config.{key}[0]").values()) == {("verified", None)}
    assert task_rows(with_entry, 1)[None] == ("verified", None)


def test_an_eos_vrf_neighbor_without_a_remote_as_claims_nothing(callback):  # noqa: F811
    plan = plan_of(callback, [global_task("eos", PLAIN, vrfs=[{"vrf": "BLUE", "neighbor": [
        VRF_PLAIN, {"neighbor_address": "10.1.0.2"}]}])])
    assert plan.problems == []
    assert {(item.peer, item.cell.to_dict()["vrf"]) for item in plan.obligations if item.peer} == {
        ("10.0.0.9", "default"), ("10.1.0.9", "BLUE")}
    assert_no_verified_row_without_a_claim(plan, {1: ("config.vrfs[0].neighbor[1]",)}, NO_REMOTE_REASON)


@pytest.mark.parametrize("vendor", ["ios", "eos"])
@pytest.mark.parametrize("shut_first", [False, True], ids=["remote-as-first", "shutdown-first"])
def test_a_remote_as_named_by_another_task_keeps_todays_claims(callback, vendor, shut_first):  # noqa: F811
    tasks = [global_task(vendor, NAMED_2), global_task(vendor, SHUT[vendor])]
    plan = plan_of(callback, tasks[::-1] if shut_first else tasks)
    assert plan.problems == []
    assert [(item.kind, dict(item.expected)) for item in plan.obligations if item.peer == "10.0.0.2"] == [
        (bgp.NEIGHBOR_CONFIGURED, {"remote_as": 65002}), (bgp.SESSION_ADMIN_DOWN, {"remote_as": 65002})]
    assert {state for item in plan.coverage for state in [item["disposition"]]} == {"verified"}


def test_a_neighbor_without_a_remote_as_alone_on_its_device_adds_no_claim(callback):  # noqa: F811
    with_entry = plan_of(callback, [global_task("ios", PLAIN), global_task("eos", ADDRESS_ONLY)])
    without = plan_of(callback, [global_task("ios", PLAIN), global_task("eos")])
    assert with_entry.problems == [] and obligations(with_entry) == obligations(without)
    assert {item.device for item in with_entry.obligations} == {"ios-01"}
    assert_no_verified_row_without_a_claim(with_entry, {2: ("config.neighbor[0]",)}, NO_REMOTE_REASON)


@pytest.mark.parametrize("vendor", ["ios", "eos"])
def test_a_replaced_task_naming_only_a_member_keeps_its_process_claim(callback, vendor):  # noqa: F811
    plan = plan_of(callback, [global_task(vendor, MEMBER, state="replaced")])
    assert bgp.PROCESS_PRESENT in {item.kind for item in plan.obligations}
    rows = task_rows(plan, 1)
    assert rows[None] == rows["config.as_number"] == ("verified", None)
    assert rows["state"] == ("unclaimed", MEMBER_REASON)
    reasons(plan, 1, f"config.{HOSTS[vendor][2]}[0]", MEMBER_REASON)


class _NamingAdapter:
    """The real IOS adapter, with a withdrawn-rows hook that returns fixed rows."""

    def __init__(self, original, rows):
        self.original, self.rows = original, rows

    def __getattr__(self, name):
        return getattr(self.original, name)

    def withdrawn_rows(self, task, intents):
        return self.rows.get(task.sequence, [])


def test_a_legacy_hook_cannot_relabel_a_proven_leaf(monkeypatch):
    original = adapters.for_action(IOS)

    def task(sequence, *neighbors):
        args = {"config": {"as_number": "65001", "neighbors": list(neighbors)}, "state": "merged"}
        return {"sequence": sequence, "action": IOS, "host": "ios-01", "args_available": True,
                "arg_keys": sorted(args), "fields": original.extract(args)}

    tasks = [task(1, {**NAMED_2, "description": "x"}, PLAIN), task(2, {"neighbor_address": "10.0.0.8",
                                                                      "remote_as": "65008"})]
    before = planning.build_plan(tasks, HOSTVARS)
    rows = {1: [(1, "config.neighbors[0].remote_as", NO_REMOTE_REASON),
                (2, "config.neighbors[0].remote_as", NO_REMOTE_REASON),
                (1, "state", "not_a_closed_reason"),
                (1, "config.neighbors[0].description", NO_REMOTE_REASON)]}
    monkeypatch.setitem(adapters._ADAPTERS, IOS, _NamingAdapter(original, rows))
    after = planning.build_plan(tasks, HOSTVARS)
    assert after.coverage == before.coverage
    assert obligations(after) == obligations(before)


def test_the_planner_relabels_only_the_verified_rows_a_hook_names_for_its_own_task(monkeypatch):
    original = adapters.for_action(IOS)
    legacy = "test.probe.ios_bgp_global"
    monkeypatch.setitem(adapters._ADAPTERS, legacy, original)

    def task(sequence, *neighbors):
        args = {"config": {"as_number": "65001", "neighbors": list(neighbors)}, "state": "merged"}
        return {"sequence": sequence, "action": legacy, "host": "ios-01", "args_available": True,
                "arg_keys": sorted(args), "fields": original.extract(args)}

    tasks = [task(1, {**NAMED_2, "description": "x"}, PLAIN), task(2, {"neighbor_address": "10.0.0.8",
                                                                      "remote_as": "65008"})]
    before = planning.build_plan(tasks, HOSTVARS)
    rows = {1: [(1, "config.neighbors[0].remote_as", NO_REMOTE_REASON),
                (2, "config.neighbors[0].remote_as", NO_REMOTE_REASON),
                (1, "state", "not_a_closed_reason"),
                (1, "config.neighbors[0].description", NO_REMOTE_REASON)]}
    monkeypatch.setitem(adapters._ADAPTERS, legacy, _NamingAdapter(original, rows))
    after = planning.build_plan(tasks, HOSTVARS)
    changed = [(old, new) for old, new in zip(before.coverage, after.coverage, strict=True) if old != new]
    assert changed == [(
        {**old, "disposition": "verified", "reason": None},
        {**old, "disposition": "unclaimed", "reason": NO_REMOTE_REASON})
        for old in before.coverage if (old["sequence"], old["path"]) == (1, "config.neighbors[0].remote_as")]
    assert len(changed) == 1
    assert obligations(after) == obligations(before)
    # A hook that names every leaf of a task leaves its task row unclaimed.
    rows[2] = [(2, path, NO_REMOTE_REASON) for path in ("config.as_number", "config.neighbors[0].neighbor_address",
                                                       "config.neighbors[0].remote_as", "state")]
    last = planning.build_plan(tasks, HOSTVARS)
    assert task_rows(last, 2)[None] == ("unclaimed", "no_subject_in_scope")
    assert task_rows(last, 1)[None] == ("verified", None)
