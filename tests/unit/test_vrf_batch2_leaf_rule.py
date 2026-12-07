# SPDX-License-Identifier: GPL-3.0-or-later
"""Check the VRF actions added to the verified-leaf rule in the second batch."""
import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import artifact, deciding, planning
from test_vrf_categories import (  # noqa: F401
    af_args,
    captures,
    clean_spool,
    global_args,
    run_actions,
    task,
)
from test_vrf_leaf_rule import build, record, sealed, supporting_rows
from vrf_address_support import l3_args

EOS_GLOBAL = "arista.eos.eos_vrf_global"


def eos_global(*entries, state="merged"):
    return {**record(1, EOS_GLOBAL, {"config": list(entries), "state": state}), "host": "eos-01"}


def test_eos_global_links_each_input_to_the_named_vrf():
    plan = build(eos_global({"name": "RED", "rd": "2:2"}, {"name": "BLUE", "description": "blue"}))
    assert not plan.problems
    assert plan.proof is not None
    for path, name, field in (("config[0].rd", "RED", "rd"),
                              ("config[1].description", "BLUE", "description_digest")):
        (obligation, row), = supporting_rows(plan, 1, path)
        assert (obligation.device, obligation.peer, row.field) == ("eos-01", name, field)
    planning.verify_plan(sealed(plan))


def test_one_inherited_rd_must_hold_for_both_vrfs():
    from test_vrf_leaf_rule import LEGACY, entry, labels, vrfs

    inherited = record(1, LEGACY, {"rd": "1:1", "vrfs": [{"name": "BLUE"}, {"name": "RED"}], "state": "present"})
    first = build(inherited)
    assert not first.problems
    assert sorted((o.peer, row.field) for o, row in supporting_rows(first, 1, "rd")) == [
        ("BLUE", "rd"), ("RED", "rd")]
    partial = build(inherited, vrfs(2, entry("BLUE", rd="2:2")))
    assert not partial.problems
    assert labels(partial)[1, "rd"][0] == "unclaimed"
    assert {o.peer for o in partial.obligations if o.kind == "vrf.present"} == {"BLUE", "RED"}
    planning.verify_plan(sealed(partial))


def test_nested_families_keep_their_cells_and_the_original_target_positions():
    from test_vrf_leaf_rule import labels, resolution

    targets = [{"rt_value": value} for value in ("65001:22", "65001:11", "65001:22")]
    args = {"state": "merged", "config": [{"name": "BLUE", "address_families": [
        {"afi": "ipv6", "route_target": {"exports": targets}}, {"afi": "ipv4", "import_config": {"map": "allow"}}]}]}
    plan = build(record(1, "cisco.ios.ios_vrf_address_family", args))
    assert not plan.problems, plan.problems
    cells = [(o.cell.to_dict()["afi"], row.field) for o, row in supporting_rows(plan, 1, "config[0].name")]
    assert sorted(cells) == [("ipv4", "active"), ("ipv6", "active")]
    for index, expected in enumerate(("65001:22", "65001:11", "65001:22")):
        path = f"config[0].address_families[0].route_target.exports[{index}].rt_value"
        (support,) = resolution(plan, 1, path)["support"]
        contribution = next(c for c in plan.proof["contributions"] if c["id"] == support["contribution"])
        assert contribution["component"] == {"member": expected}
        (obligation, row), = supporting_rows(plan, 1, path)
        assert (obligation.cell.to_dict()["afi"], obligation.expected["comparison"], row.field) == (
            "ipv6", "contains", "rt_export")
    path = "config[0].address_families[1].import_config.map"
    assert sorted(row.field for _, row in supporting_rows(plan, 1, path)) == ["import_form", "import_map"]
    assert labels(plan)[1, "state"] == ("verified", None)
    planning.verify_plan(sealed(plan))


def test_membership_replacement_checks_the_interface_and_default_vrf():
    from test_vrf_leaf_rule import labels

    action = "cisco.ios.ios_vrf_interfaces"
    args = {"state": "replaced", "config": [{"name": "Loopback101"}]}
    plan = build(record(1, action, args))
    assert not plan.problems, plan.problems
    for path in ("config[0].name", "state"):
        (obligation, row), = supporting_rows(plan, 1, path)
        assert (obligation.kind, obligation.peer, row.field, row.expected.value) == (
            "vrf_interface.in_default", "Loopback101", "vrf", "default")
        assert labels(plan)[1, path] == ("verified", None)
    planning.verify_plan(sealed(plan))


def test_ios_legacy_default_membership_keeps_its_check_and_interface_reader_limit():
    from test_vrf_leaf_rule import LEGACY, labels

    plan = build(record(1, LEGACY, {"name": "default", "interfaces": ["Loopback101"], "state": "present"}))
    assert not plan.problems, plan.problems
    assert labels(plan)[1, "name"] == ("unclaimed", "no_admission_for_leaf")
    assert labels(plan)[1, "interfaces[0]"] == ("unclaimed", "no_reader_for_mode")
    assert [(o.peer, row.field) for o, row in supporting_rows(plan, 1, "state")] == [("Loopback101", "vrf")]


def test_removing_one_inherited_rd_from_the_requirement_is_refused():
    from copy import deepcopy

    from ansible_collections.converg.verify.plugins.plugin_utils import proof
    from test_vrf_leaf_rule import LEGACY

    plan = build(record(1, LEGACY, {"rd": "1:1", "vrfs": [{"name": "BLUE"}, {"name": "RED"}]}))
    assert not plan.problems, plan.problems
    section = deepcopy(plan.proof)
    leaf = next(item for item in section["leaves"] if item["path"] == "rd")
    dropped = leaf["requirement"]["demands"].pop()
    contribution = next(item for item in section["contributions"] if item["id"] == dropped)
    contribution["origins"].remove(leaf["id"])
    resolutions, problems = proof.resolve(section, plan.obligations)
    assert problems
    broken = next(item for item in resolutions if item["path"] == "rd")
    assert broken["disposition"] == "integrity"
    assert broken["detail"] == "the requirement does not match every source location of this input"


def test_eos_aggregate_override_uses_only_its_own_rd():
    action = "arista.eos.eos_vrf"
    args = {"rd": "1:1", "aggregate": [{"name": "BLUE"}, {"name": "RED", "rd": "2:2", "state": "present"}]}
    plan = build({**record(1, action, args), "host": "eos-01"})
    assert not plan.problems, plan.problems
    for path, name, value in (("rd", "BLUE", "1:1"), ("aggregate[1].rd", "RED", "2:2")):
        (obligation, row), = supporting_rows(plan, 1, path)
        assert (obligation.peer, row.field, obligation.expected["rd"]) == (name, "rd", value)
    assert {o.peer for o, _ in supporting_rows(plan, 1, "aggregate[1].state")} == {"RED"}
    planning.verify_plan(sealed(plan))


EXAMPLES = [
    ("ios", "vrf", {"name": "CV_A", "rd": "65001:101"}, "rd"),
    ("eos", "vrf", {"name": "CV_A", "interfaces": ["Loopback101"]}, "interfaces[0]"),
    ("ios", "vrf_interfaces", {"config": [{"name": "Loopback101", "vrf_name": "CV_A"}]}, "config[0].vrf_name"),
    ("ios", "vrf_address_family", af_args(), "config[0].address_families[0].afi"),
    ("eos", "vrf_global", global_args("eos"), "config[0].name"),
    ("eos", "l3_interfaces", l3_args(ipv4=[{"address": "10.202.1.1/24"}]), "config[0].ipv4[0].address"),
]


@pytest.mark.parametrize("vendor,module,args,path", EXAMPLES)
def test_artifact_replays_the_supported_input_and_requires_a_fresh_capture(monkeypatch, tmp_path, vendor, module, args, path):
    written = task(vendor, module, args)
    plan, fragment, result, _ = run_actions(monkeypatch, tmp_path, written, captures(vendor))
    assert result.status == "PASS", result.summary
    document = {**plan.to_dict(), "digest": plan.digest()}
    planning.verify_plan(document)
    body, _ = deciding.build_body_and_counts(document, [fragment])
    reading = artifact.recomputed_result(result, body)["reading"]
    assert [(r["disposition"], r["reason"]) for r in reading["coverage"] if r["path"] == path] == [("verified", None)]
    del written["fields"]["proof"]
    old = build(written)
    assert any(code == "INTEGRITY_FAILED" and "Recapture the run" in detail for code, detail in old.problems)
    assert all(r["disposition"] != "verified" for r in old.coverage)


def test_an_export_leaf_cannot_use_an_import_row():
    args = af_args(route_target={"export": "1:1", "import_config": "2:2"})
    written = record(1, "cisco.ios.ios_vrf_address_family", args)
    targets = written["fields"]["proof"]["entries"][0]["targets"]
    export, imp = "route_target.export", "route_target.import_config"
    targets[export], targets[imp] = targets[imp], targets[export]
    plan = build(written)
    assert any(code == "INTEGRITY_FAILED" for code, _ in plan.problems)
    assert all(row["disposition"] != "verified" for row in plan.coverage)


def test_an_inherited_scalar_cannot_have_two_values():
    written = record(1, "cisco.ios.ios_vrf", {"vrfs": [{"name": "BLUE"}, {"name": "RED"}], "rd": "1:1"})
    written["fields"]["entries"][0]["values"]["rd"] = "2:2"
    plan = build(written)
    assert any(code == "INTEGRITY_FAILED" for code, _ in plan.problems)
    assert all(row["disposition"] != "verified" for row in plan.coverage)


@pytest.mark.parametrize("vendor", ["ios", "eos"])
@pytest.mark.parametrize("option", [{"delay": 5}, {"purge": False}])
def test_legacy_control_options_leave_the_name_verified(vendor, option):
    from test_vrf_leaf_rule import labels

    plan = build(task(vendor, "vrf", {"name": "BLUE", **option}))
    assert not plan.problems, plan.problems
    assert labels(plan)[1, next(iter(option))] == ("unclaimed", "no_admission_for_leaf")
    assert labels(plan)[1, "name"] == ("verified", None)
    planning.verify_plan(sealed(plan))


@pytest.mark.parametrize("vendor,collection", [("ios", "vrfs"), ("eos", "aggregate")])
def test_state_of_an_entry_without_effects_keeps_the_sibling_verified(vendor, collection):
    from test_vrf_leaf_rule import labels

    plan = build(task(vendor, "vrf", {collection: [{"name": "default", "state": "present"}, {"name": "BLUE"}]}))
    assert not plan.problems, plan.problems
    assert labels(plan)[1, collection + "[0].state"] == ("unclaimed", "no_admission_for_leaf")
    assert labels(plan)[1, collection + "[1].name"] == ("verified", None)
    planning.verify_plan(sealed(plan))
