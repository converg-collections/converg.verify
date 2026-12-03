# SPDX-License-Identifier: GPL-3.0-or-later
"""IOS L3 interface coverage: each written address leaf links to its own slot and an address row.

Every record here comes from the adapter's real `extract`, as the capture callback stores
it. Expected labels and rows are written out by hand; no case asks the resolver what the
answer should be.
"""
import json

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import (
    adapters,
    bindings,
    planning,
    proof,
)
from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
from test_vrf_leaf_rule import (
    GLOBAL,
    LEGACY,
    build,
    entry,
    labels,
    record,
    refused,
    resolution,
    sealed,
    supporting_rows,
    vrfs,
)

L3 = "cisco.ios.ios_l3_interfaces"
MEMBERSHIP = "cisco.ios.ios_vrf_interfaces"
ADDRESS = "vrf_interface.address"
VERIFIED = ("verified", None)


def l3(sequence, *entries, state="merged"):
    return record(sequence, L3, {"config": list(entries), "state": state})


def interface(name="Loopback1", **families):
    return {"name": name, **families}


def v4(address, **selectors):
    return {"address": address, **selectors}


def member(sequence, name="Loopback1", vrf="BLUE", state="merged"):
    return record(sequence, MEMBERSHIP, {"config": [{"name": name, "vrf_name": vrf}], "state": state})


def slot_of(plan, sequence, path):
    """The one address row a leaf's resolution names, as (kind, field, comparison)."""
    (obligation, row), = supporting_rows(plan, sequence, path)
    return obligation.kind, row.field, row.expected


def test_the_adapter_declares_proof_for_ios_l3_only():
    assert L3 in bindings.PROOF_ACTIONS and proof.is_migrated(L3)
    assert not proof.is_migrated("arista.eos.eos_l3_interfaces")
    assert not proof.is_migrated(MEMBERSHIP)


def test_capture_binds_each_address_and_selector_path_to_its_own_slot():
    args = {"state": "merged", "config": [interface(
        ipv4=[v4("10.0.0.1 255.255.255.0"), v4("10.0.2.1/24", secondary=True), v4("10.0.1.1/24", secondary=True),
              v4("10.0.2.1 255.255.255.0", secondary=True)],
        ipv6=[{"address": "2001:DB8::1/64", "eui": True}, {"address": "FE80::1", "link_local": True, "eui": False},
              {"address": "2001:db8:1::1/64", "link_local": False}])]}
    fields = adapters.for_action(L3).extract(args)
    metadata = fields["proof"]
    assert metadata["version"] == proof.CAPTURE_PROOF_VERSION
    assert metadata["entries"] == [{"entry": "config[0]", "category": "vrf_interface", "key": "Loopback1",
                                    "cell": {}, "implicit": []}]
    leaves = {leaf["path"]: leaf for leaf in metadata["leaves"]}
    assert set(leaves) == set(fields["leaf_paths"]) and len(leaves) == len(metadata["leaves"])

    def slot(path):
        return leaves[path]["entry"], leaves[path]["role"], leaves[path]["attribute"], leaves[path]["component"]

    # Each path binds to the value its own item wrote, before the set is sorted and merged.
    assert slot("config[0].ipv4[0].address") == (0, "value", "ipv4", None)
    assert slot("config[0].ipv4[1].address") == slot("config[0].ipv4[1].secondary") == (
        0, "value", "ipv4_secondary", {"member": "10.0.2.1/24"})
    assert slot("config[0].ipv4[2].address") == (0, "value", "ipv4_secondary", {"member": "10.0.1.1/24"})
    assert slot("config[0].ipv4[3].address") == (0, "value", "ipv4_secondary", {"member": "10.0.2.1/24"})
    assert slot("config[0].ipv6[0].address") == slot("config[0].ipv6[0].eui") == (
        0, "value", "ipv6_eui_prefixes", {"member": "2001:db8::/64"})
    assert (slot("config[0].ipv6[1].address") == slot("config[0].ipv6[1].link_local")
            == slot("config[0].ipv6[1].eui") == (0, "value", "ipv6_link_local", None))
    assert slot("config[0].ipv6[2].address") == slot("config[0].ipv6[2].link_local") == (
        0, "value", "ipv6_addresses", {"member": "2001:db8:1::1/64"})
    assert leaves["config[0].name"] == {"path": "config[0].name", "entry": 0, "role": "entry"}
    assert leaves["state"] == {"path": "state", "role": "state"}
    # The capture keeps canonical values only.
    assert "FE80" not in json.dumps(metadata) and "255.255.255.0" not in json.dumps(metadata)


@pytest.mark.parametrize("order", ["name_first", "name_last"])
def test_a_name_only_entry_never_borrows_the_proof_of_another_entry(order):
    bare, full = (0, 1) if order == "name_first" else (1, 0)
    entries = [interface(), interface(ipv4=[v4("10.0.0.1/24")])]
    plan = build(l3(1, *(entries if order == "name_first" else entries[::-1])))
    assert not plan.problems
    assert labels(plan) == {
        (1, None): VERIFIED, (1, "state"): VERIFIED,
        (1, f"config[{bare}].name"): ("unclaimed", "no_subject_in_scope"),
        (1, f"config[{full}].name"): VERIFIED, (1, f"config[{full}].ipv4[0].address"): VERIFIED}
    assert slot_of(plan, 1, f"config[{full}].ipv4[0].address") == (ADDRESS, "ipv4", c.Equals("10.0.0.1/24"))
    assert slot_of(plan, 1, f"config[{full}].name") == (ADDRESS, "ipv4", c.Equals("10.0.0.1/24"))
    leaf = next(item for item in plan.proof["leaves"] if item["path"] == f"config[{bare}].name")
    assert leaf["no_claim"] == {"reason": "no_subject_in_scope", "rule": "entry_without_effect", "vaulted": False}


def test_a_name_only_interface_beside_another_interface_claims_nothing():
    plan = build(l3(1, interface("Loopback2"), interface(ipv4=[v4("10.0.0.1/24")])))
    assert not plan.problems
    assert labels(plan)[(1, "config[0].name")] == ("unclaimed", "no_subject_in_scope")
    assert labels(plan)[(1, "config[1].name")] == VERIFIED
    assert not [item for item in plan.obligations if item.peer == "Loopback2"]


@pytest.mark.parametrize("beside", [False, True])
def test_a_task_of_name_only_entries_claims_nothing_and_voids_nothing(beside):
    records = [vrfs(1, entry("BLUE", rd="1:1"))] if beside else []
    sequence = len(records) + 1
    plan = build(*records, l3(sequence, interface(), interface("Loopback2")))
    assert not plan.problems
    assert labels(plan, sequence) == {
        (sequence, None): ("unclaimed", "no_subject_in_scope"),
        (sequence, "config[0].name"): ("unclaimed", "no_subject_in_scope"),
        (sequence, "config[1].name"): ("unclaimed", "no_subject_in_scope"),
        (sequence, "state"): ("unclaimed", "no_subject_in_scope")}
    assert {leaf["path"]: leaf["no_claim"]["rule"] for leaf in plan.proof["leaves"] if leaf["sequence"] == sequence} == {
        "config[0].name": "entry_without_effect", "config[1].name": "entry_without_effect",
        "state": "task_without_effect"}
    if beside:
        # The other task keeps its own claims.
        assert labels(plan, 1)[(1, "config.vrfs[0].rd")] == VERIFIED


def test_skipped_items_keep_the_written_index_of_later_items():
    plan = build(l3(1, interface(
        ipv4=[{"secondary": True}, v4("dhcp"), v4("10.0.0.1/24")],
        ipv6=[{"address": "2001:db8::1/64", "cga": True}, {"eui": False}, {"address": "2001:db8::2/64"}])))
    assert not plan.problems
    assert labels(plan) == {
        (1, None): VERIFIED, (1, "state"): VERIFIED, (1, "config[0].name"): VERIFIED,
        (1, "config[0].ipv4[0].secondary"): ("unclaimed", "no_admission_for_leaf"),
        (1, "config[0].ipv4[1].address"): ("unclaimed", "no_admission_for_leaf"),
        (1, "config[0].ipv4[2].address"): VERIFIED,
        (1, "config[0].ipv6[0].address"): ("unclaimed", "no_reader_for_leaf"),
        (1, "config[0].ipv6[0].cga"): ("unclaimed", "no_reader_for_leaf"),
        (1, "config[0].ipv6[1].eui"): ("unclaimed", "no_admission_for_leaf"),
        (1, "config[0].ipv6[2].address"): VERIFIED}
    rules = {leaf["path"]: leaf["no_claim"]["rule"] for leaf in plan.proof["leaves"] if "no_claim" in leaf}
    assert rules == {"config[0].ipv4[0].secondary": "selector_without_address",
                     "config[0].ipv4[1].address": "unadmitted_address_form",
                     "config[0].ipv6[0].address": "unread_address_form",
                     "config[0].ipv6[0].cga": "unread_leaf",
                     "config[0].ipv6[1].eui": "selector_without_address"}
    assert slot_of(plan, 1, "config[0].ipv4[2].address") == (ADDRESS, "ipv4", c.Equals("10.0.0.1/24"))
    assert slot_of(plan, 1, "config[0].ipv6[2].address") == (
        ADDRESS, "ipv6_addresses", c.OrderedSubsequence(("2001:db8::2/64",)))


@pytest.mark.parametrize("family,item,reasons", [
    ("ipv4", {"address": "dhcp"}, {"address": ("no_admission_for_leaf", "unadmitted_address_form")}),
    ("ipv4", {"address": "10.0.0.1/24", "dhcp": {"enable": True}},
     {"address": ("no_admission_for_leaf", "unadmitted_address_form"), "dhcp.enable": ("no_reader_for_leaf", "unread_leaf")}),
    ("ipv4", {"dhcp": {"enable": True}}, {"dhcp.enable": ("no_reader_for_leaf", "unread_leaf")}),
    ("ipv4", {"dhcp_client": "GigabitEthernet1"}, {"dhcp_client": ("no_reader_for_leaf", "unread_leaf")}),
    ("ipv6", {"dhcp": {"enable": True}}, {"dhcp.enable": ("no_reader_for_leaf", "unread_leaf")}),
])
def test_each_dhcp_form_keeps_its_own_reason(family, item, reasons):
    plan = build(l3(1, interface(**{family: [item]})))
    assert not plan.problems
    path = f"config[0].{family}[0]."
    assert {key[1][len(path):]: label for key, label in labels(plan).items() if (key[1] or "").startswith(path)} == {
        key: ("unclaimed", reason) for key, (reason, _) in reasons.items()}
    rules = {leaf["path"][len(path):]: leaf["no_claim"]["rule"] for leaf in plan.proof["leaves"]
             if leaf["path"].startswith(path) and "no_claim" in leaf}
    assert rules == {key: rule for key, (_, rule) in reasons.items()}


def test_an_invalid_entry_refuses_the_whole_task():
    plan = build(l3(1, interface(ipv4=[v4("10.0.0.300/24")]), interface("Loopback2", ipv4=[v4("10.0.0.1/24")])))
    assert not [row for row in plan.coverage if row["disposition"] == "verified"]
    assert not plan.obligations and plan.proof is None


@pytest.mark.parametrize("family,item", [("ipv4", v4("10.0.0.300/24")), ("ipv6", {"address": "2001:db8::g/64"})])
def test_a_refused_address_keeps_the_reason_of_its_refused_task(family, item):
    plan = build(l3(1, interface(**{family: [item]})))
    refusal = ("unclaimed", "no_admission_for_leaf")
    assert labels(plan) == {(1, None): refusal, (1, "state"): refusal, (1, "config[0].name"): refusal,
                            (1, f"config[0].{family}[0].address"): refusal}
    assert not plan.obligations and plan.proof is None


@pytest.mark.parametrize("beside", ["alone", "refused_entry"])
def test_a_valid_name_only_entry_claims_no_subject_only_in_a_task_converg_accepts(beside):
    entries = [interface()] + ([interface("Loopback2", ipv4=[v4("10.0.0.300/24")])] if beside == "refused_entry" else [])
    plan = build(l3(1, *entries))
    if beside == "alone":
        assert not plan.problems
        assert labels(plan)[(1, "config[0].name")] == ("unclaimed", "no_subject_in_scope")
        assert labels(plan)[(1, "state")] == ("unclaimed", "no_subject_in_scope")
        leaf = next(item for item in plan.proof["leaves"] if item["path"] == "config[0].name")
        assert leaf["no_claim"]["rule"] == "entry_without_effect"
    else:
        # A refused task labels every leaf with its refusal reason, the valid entry included.
        refusal = ("unclaimed", "no_admission_for_leaf")
        assert labels(plan) == {(1, None): refusal, (1, "state"): refusal, (1, "config[0].name"): refusal,
                                (1, "config[1].name"): refusal, (1, "config[1].ipv4[0].address"): refusal}
        assert plan.proof is None


def test_equal_canonical_members_at_different_indices_share_one_contribution():
    plan = build(l3(1, interface(ipv4=[v4("10.0.0.1/24"), v4("10.0.1.1/24", secondary=True),
                                       v4("10.0.1.1 255.255.255.0", secondary=True)])))
    assert not plan.problems
    paths = [f"config[0].ipv4[{index}].{leaf}" for index in (1, 2) for leaf in ("address", "secondary")]
    supports = [resolution(plan, 1, path)["support"] for path in paths if (1, path) in labels(plan)]
    assert len(supports) == 4 and all(labels(plan)[(1, path)] == VERIFIED for path in paths if (1, path) in labels(plan))
    (contribution,) = {support["contribution"] for items in supports for support in items}
    record_ = next(item for item in plan.proof["contributions"] if item["id"] == contribution)
    # Every written path stays accounted for: each is an origin of the shared member.
    assert record_["origins"] == sorted(f"1:{path}" for path in paths if (1, path) in labels(plan))
    assert slot_of(plan, 1, "config[0].ipv4[2].address") == (
        ADDRESS, "ipv4_secondary", c.OrderedSubsequence(("10.0.1.1/24",)))


def test_swapped_indices_keep_each_value_with_its_own_leaf():
    first = build(l3(1, interface(ipv4=[v4("10.0.1.1/24", secondary=True), v4("10.0.2.1/24", secondary=True)])))
    second = build(l3(1, interface(ipv4=[v4("10.0.2.1/24", secondary=True), v4("10.0.1.1/24", secondary=True)])))

    def member_of(plan, path):
        cid, = {support["contribution"] for support in resolution(plan, 1, path)["support"]}
        return next(item["value"] for item in plan.proof["contributions"] if item["id"] == cid)

    assert [member_of(first, f"config[0].ipv4[{index}].address") for index in (0, 1)] == ["10.0.1.1/24", "10.0.2.1/24"]
    assert [member_of(second, f"config[0].ipv4[{index}].address") for index in (0, 1)] == ["10.0.2.1/24", "10.0.1.1/24"]


@pytest.mark.parametrize("family,item,attribute,value,ignored", [
    ("ipv4", v4("10.0.1.1/24", secondary=True), "ipv4_secondary", ("10.0.1.1/24",), ()),
    ("ipv4", v4("10.0.1.1/24", secondary=False), "ipv4", "10.0.1.1/24", ()),
    ("ipv6", {"address": "2001:db8::1/64", "eui": True}, "ipv6_eui_prefixes", ("2001:db8::/64",), ()),
    ("ipv6", {"address": "2001:db8::1/64", "eui": False}, "ipv6_addresses", ("2001:db8::1/64",), ()),
    ("ipv6", {"address": "fe80::1", "link_local": True}, "ipv6_link_local", "fe80::1", ()),
    ("ipv6", {"address": "2001:db8::1/64", "link_local": False}, "ipv6_addresses", ("2001:db8::1/64",), ()),
    ("ipv6", {"address": "fe80::1", "eui": False, "link_local": True}, "ipv6_link_local", "fe80::1", ()),
    ("ipv6", {"address": "2001:db8::1/64", "eui": True, "link_local": True}, "ipv6_eui_prefixes", ("2001:db8::/64",),
     ("link_local",)),
    ("ipv6", {"address": "2001:db8::1/64", "eui": True, "link_local": False}, "ipv6_eui_prefixes", ("2001:db8::/64",),
     ("link_local",)),
], ids=["secondary", "primary", "eui", "not_eui", "link_local", "not_link_local", "link_local_not_eui",
        "eui_over_link_local", "eui_and_not_link_local"])
def test_each_written_selector_binds_to_the_slot_it_selects(family, item, attribute, value, ignored):
    plan = build(l3(1, interface(**{family: [item]})))
    assert not plan.problems
    expected = c.Equals(value) if isinstance(value, str) else c.OrderedSubsequence(value)
    for key in item:
        path = f"config[0].{family}[0].{key}"
        if key in ignored:
            # The chosen slot's row does not prove a selector the module ignored.
            assert labels(plan)[(1, path)] == ("unclaimed", "no_admission_for_leaf")
            leaf = next(leaf for leaf in plan.proof["leaves"] if leaf["path"] == path)
            assert leaf["no_claim"]["rule"] == "selector_ignored"
            continue
        assert labels(plan)[(1, path)] == VERIFIED, path
        assert slot_of(plan, 1, path) == (ADDRESS, attribute, expected)


def test_an_ignored_selector_cannot_carry_the_chosen_slot():
    document = sealed(build(l3(1, interface(ipv6=[{"address": "2001:db8::1/64", "eui": True, "link_local": True}]))))
    planning.verify_plan(document)
    leaves = {leaf["path"]: leaf for leaf in document["proof"]["leaves"]}
    ignored, chosen = leaves["config[0].ipv6[0].link_local"], leaves["config[0].ipv6[0].eui"]
    del ignored["no_claim"]
    ignored.update(requirement=dict(chosen["requirement"]), entry=chosen["entry"], label=dict(chosen["label"]))
    for row in document["coverage"]:
        if row["path"] == ignored["path"]:
            row.update(disposition="verified", reason=None)
    refused(document)


def test_a_replaced_name_only_entry_is_judged_on_the_defaults_it_sets():
    plan = build(l3(1, interface("Loopback2"), state="replaced"))
    assert not plan.problems
    assert labels(plan) == {(1, None): VERIFIED, (1, "state"): VERIFIED, (1, "config[0].name"): VERIFIED}
    rows = {row.field: row.expected for _obligation, row in supporting_rows(plan, 1, "config[0].name")}
    assert rows == {"ipv4": c.Equals(None), "ipv6_link_local": c.Equals(None), "ipv4_secondary": c.OrderedEquals(()),
                    "ipv6_addresses": c.OrderedEquals(()), "ipv6_eui_prefixes": c.OrderedEquals(())}
    assert {support["recipe"] for support in resolution(plan, 1, "config[0].name")["support"]} == {
        f"vrf_interface.address.{name}.default" for name in rows}
    # The defaults keep their implicit rule: the name is not their written origin.
    defaults = [item for item in plan.proof["contributions"] if item["polarity"] == "default"]
    assert len(defaults) == 5 and all(item["rule"] == "platform_default" and not item["origins"] for item in defaults)


def test_a_later_reset_ends_the_earlier_defaults_and_owns_its_own():
    plan = build(l3(1, interface(), state="replaced"),
                 l3(2, interface(ipv4=[v4("10.0.0.1/24")]), state="replaced"),
                 l3(3, interface(ipv4=[v4("10.0.9.1/24")])))
    assert not plan.problems
    assert labels(plan) == {
        (1, None): ("unclaimed", "no_subject_in_scope"),
        (1, "config[0].name"): ("unclaimed", "superseded_by_later_task"),
        (1, "state"): ("unclaimed", "superseded_by_later_task"),
        (2, None): ("unclaimed", "no_subject_in_scope"),
        (2, "config[0].name"): ("unclaimed", "superseded_by_later_task"),
        (2, "config[0].ipv4[0].address"): ("unclaimed", "superseded_by_later_task"),
        (2, "state"): ("unclaimed", "superseded_by_later_task"),
        (3, None): VERIFIED, (3, "config[0].name"): VERIFIED, (3, "config[0].ipv4[0].address"): VERIFIED,
        (3, "state"): VERIFIED}
    # Task 2 names ipv4, which supersedes task 1's ipv4 default; its reset ends the others.
    cause = resolution(plan, 1, "config[0].name")["cause"]
    assert (cause["sequence"], cause["outcome"]) == (2, "superseded")
    fates = {fate["contribution"]: fate["outcome"] for fate in plan.proof["fates"]}
    assert sorted((item["attribute"], fates[item["id"]]) for item in plan.proof["contributions"]
                  if item["expression"] == "e1.0") == [
        ("ipv4", "superseded"), ("ipv4_secondary", "reset"), ("ipv6_addresses", "reset"),
        ("ipv6_eui_prefixes", "reset"), ("ipv6_link_local", "reset")]
    cause = resolution(plan, 2, "config[0].ipv4[0].address")["cause"]
    assert (cause["sequence"], cause["outcome"]) == (3, "superseded")
    owners = {item["attribute"]: item["expression"] for item in plan.proof["contributions"]
              if item["polarity"] == "default"
              and next(fate for fate in plan.proof["fates"] if fate["contribution"] == item["id"])["outcome"] == "live"}
    assert owners == {name: "e2.0" for name in ("ipv4_secondary", "ipv6_addresses", "ipv6_link_local",
                                                "ipv6_eui_prefixes")}


def test_a_later_merge_ends_the_exact_set_but_keeps_the_earlier_member():
    plan = build(l3(1, interface(ipv4=[v4("10.0.0.1/24"), v4("10.0.1.1/24", secondary=True)]), state="replaced"),
                 l3(2, interface(ipv4=[v4("10.0.2.1/24", secondary=True)])))
    assert not plan.problems
    assert labels(plan) == {
        (1, None): VERIFIED, (1, "config[0].ipv4[0].address"): VERIFIED,
        (1, "config[0].ipv4[1].address"): VERIFIED, (1, "config[0].ipv4[1].secondary"): VERIFIED,
        (1, "config[0].name"): ("unclaimed", "superseded_by_later_task"),
        (1, "state"): ("unclaimed", "superseded_by_later_task"),
        (2, None): VERIFIED, (2, "config[0].name"): VERIFIED, (2, "config[0].ipv4[0].address"): VERIFIED,
        (2, "config[0].ipv4[0].secondary"): VERIFIED, (2, "state"): VERIFIED}
    # The composed write stays replaced, so the final row is an exact set holding both members.
    final = c.OrderedEquals(("10.0.1.1/24", "10.0.2.1/24"))
    assert slot_of(plan, 1, "config[0].ipv4[1].address") == (ADDRESS, "ipv4_secondary", final)
    assert slot_of(plan, 2, "config[0].ipv4[0].address") == (ADDRESS, "ipv4_secondary", final)


def test_a_contains_row_never_proves_an_exact_address_set():
    plan = build(l3(1, interface(ipv4=[v4("10.0.1.1/24", secondary=True)])))
    obligation = next(item for item in plan.obligations if item.kind == ADDRESS)
    row = next(item for item in obligation.rows if item.field == "ipv4_secondary")
    assert row.expected == c.OrderedSubsequence(("10.0.1.1/24",))

    def proved(component, value, polarity="asserted"):
        contribution = {"id": "0" * 16, "attribute": "ipv4_secondary", "component": component, "value": value,
                        "polarity": polarity}
        return any(proof.matches(recipe, contribution, obligation.subject, "vrf_interface", obligation, row)
                   for recipe in proof.recipes("vrf_interface"))

    assert proved({"member": "10.0.1.1/24"}, "10.0.1.1/24")
    assert not proved({"member": "10.0.9.1/24"}, "10.0.9.1/24")
    assert not proved({"exact": True}, ["10.0.1.1/24"])
    assert not proved(None, ["10.0.1.1/24"], "default")


@pytest.mark.parametrize("order", ["address_first", "membership_first"])
@pytest.mark.parametrize("membership", ["vrf_interfaces", "vrf_interfaces_replaced", "legacy_vrf"])
def test_a_vrf_membership_write_keeps_the_address_requirement_in_both_orders(order, membership):
    def writer(sequence):
        if membership == "legacy_vrf":
            return record(sequence, LEGACY, {"name": "BLUE", "rd": "1:1", "interfaces": ["Loopback1"],
                                             "state": "present"})
        return member(sequence, state="replaced" if membership.endswith("replaced") else "merged")

    first, second = (1, 2) if order == "address_first" else (2, 1)
    plan = build(*sorted([l3(first, interface(ipv4=[v4("10.0.0.1/24")])), writer(second)],
                         key=lambda item: item["sequence"]))
    assert not [item for item in plan.problems if item[0] == "INTEGRITY_FAILED"], plan.problems
    assert labels(plan, first) == {(first, None): VERIFIED, (first, "config[0].name"): VERIFIED,
                                   (first, "config[0].ipv4[0].address"): VERIFIED, (first, "state"): VERIFIED}
    # Only an address row proves an address; the membership rows of the same interface never do.
    for path in ("config[0].name", "config[0].ipv4[0].address"):
        assert slot_of(plan, first, path) == (ADDRESS, "ipv4", c.Equals("10.0.0.1/24"))
    assert {item.kind for item in plan.obligations if item.peer == "Loopback1"} >= {"vrf_interface.member", ADDRESS}
    # A later address write ends the earlier one, whichever order the membership came in.
    later = build(*sorted([l3(first, interface(ipv4=[v4("10.0.0.1/24")])), writer(second)],
                          key=lambda item: item["sequence"]), l3(3, interface(ipv4=[v4("10.0.9.1/24")])))
    assert labels(later, first)[(first, "config[0].ipv4[0].address")] == ("unclaimed", "superseded_by_later_task")
    assert labels(later, 3)[(3, "config[0].ipv4[0].address")] == VERIFIED
    assert resolution(later, first, "config[0].ipv4[0].address")["cause"]["sequence"] == 3


def test_a_capture_record_that_binds_a_selector_to_another_item_is_refused():
    item = l3(1, interface(ipv4=[v4("10.0.1.1/24", secondary=True), v4("10.0.2.1/24", secondary=True)]))
    for leaf in item["fields"]["proof"]["leaves"]:
        if leaf["path"] == "config[0].ipv4[0].secondary":
            leaf["component"] = {"member": "10.0.2.1/24"}
    plan = build(item)
    assert any(code == "INTEGRITY_FAILED" and "config[0].ipv4[0]" in detail for code, detail in plan.problems)
    assert not [row for row in plan.coverage if row["disposition"] == "verified"]


@pytest.mark.parametrize("change", ["slot", "rule", "form"])
def test_an_edited_kept_capture_record_is_refused_offline(change):
    document = sealed(build(l3(1, interface(ipv4=[v4("10.0.0.1/24"), v4("10.0.1.1/24", secondary=True),
                                                  v4("dhcp")]), interface("Loopback2"))))
    planning.verify_plan(document)
    leaves = {leaf["path"]: leaf for leaf in document["proof"]["source"]["records"][0]["task"]["fields"]["proof"]["leaves"]}
    if change == "slot":
        leaves["config[0].ipv4[1].secondary"]["attribute"] = "ipv4"
        leaves["config[0].ipv4[1].secondary"]["component"] = None
    elif change == "rule":
        leaves["config[1].name"]["rule"] = "unread_leaf"
    else:
        leaves["config[0].ipv4[2].address"]["form"] = "cga"
    refused(document)


def test_the_mixed_vrf_and_l3_plan_traces_both_categories():
    plan = build(vrfs(1, entry("BLUE", rd="1:1")), member(2), l3(3, interface(ipv4=[v4("10.0.0.1/24")])))
    assert not [item for item in plan.problems if item[0] == "INTEGRITY_FAILED"], plan.problems
    document = sealed(plan)
    planning.verify_plan(document)
    assert document["proof"]["recipes"] == {"vrf": "vrf.v1", "vrf_interface": "vrf_interface.v1"}
    assert [item["sequence"] for item in document["proof"]["source"]["records"]] == [1, 2, 3]
    assert {task["action"] for task in document["proof"]["tasks"]} == {GLOBAL, L3}
    assert labels(plan, 3)[(3, "config[0].ipv4[0].address")] == VERIFIED


def test_resolve_checks_each_l3_leaf_declaration():
    plan = build(l3(1, interface(ipv4=[v4("10.0.0.1/24"), v4("10.0.1.1/24", secondary=True), v4("dhcp")]),
                    state="replaced"))
    assert not plan.problems
    base = json.loads(json.dumps(plan.proof))

    def details(change):
        section = json.loads(json.dumps(base))
        change(section)
        resolutions, _problems = proof.resolve(section, plan.obligations)
        return {item["path"]: item["detail"] for item in resolutions}

    def leaf(section, path):
        return next(item for item in section["leaves"] if item["path"] == path)

    def declared(section, path):
        metadata = section["source"]["records"][0]["task"]["fields"]["proof"]
        return next(item for item in metadata["leaves"] if item["path"] == path)

    def contribution(section, attribute, component):
        return next(item["id"] for item in section["contributions"]
                    if item["attribute"] == attribute and item["component"] == component)

    assert details(lambda section: None)["config[0].name"] == ""
    # The name demands every value of its entry, the defaults of replaced included.
    assert details(lambda section: leaf(section, "config[0].name")["requirement"]["demands"].pop())[
        "config[0].name"] == "the entry requirement is not every value of its entry"
    # An IPv4 path feeds an IPv4 slot only, and a set member, never the whole set.
    assert details(lambda section: leaf(section, "config[0].ipv4[0].address")["requirement"].update(
        demands=[contribution(section, "ipv6_addresses", None)]))[
        "config[0].ipv4[0].address"] == "the requirement does not match the attribute the leaf feeds"
    assert details(lambda section: leaf(section, "config[0].ipv4[1].secondary")["requirement"].update(
        demands=[contribution(section, "ipv4_secondary", {"exact": True})]))[
        "config[0].ipv4[1].secondary"] == "the requirement does not match the part of the value the leaf feeds"

    def excuse(section):
        # An address excused as a DHCP form while its own selector stays bound to a slot.
        address = leaf(section, "config[0].ipv4[1].address")
        del address["requirement"]
        address.update(entry=None, label={"disposition": "unclaimed", "reason": "no_admission_for_leaf"},
                       no_claim={"reason": "no_admission_for_leaf", "rule": "unadmitted_address_form", "vaulted": False})
        declared(section, "config[0].ipv4[1].address")["form"] = "dhcp"

    assert details(excuse)["config[0].ipv4[1].address"] == "the declared no-claim rule does not cover this leaf"
    # The DHCP item is excused by its own form; another form belongs to another rule.
    assert details(lambda section: declared(section, "config[0].ipv4[2].address").update(form="cga"))[
        "config[0].ipv4[2].address"] == "the declared no-claim rule does not cover this leaf"
