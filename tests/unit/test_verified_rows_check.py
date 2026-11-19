"""The opt-in check for verified rows without an obligation finds them and changes nothing."""
import json
import os
from dataclasses import replace

import verified_rows
from ansible_collections.converg.verify.plugins.plugin_utils import planning
from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp
from test_bgp_peer_groups import EOS, HOSTVARS, PLAIN, captured, global_task
from test_capture_arguments import callback  # noqa: F401


def row(sequence, path, disposition="verified", reason=None, device="eos-01", action=EOS):
    return {"sequence": sequence, "device": device, "action": action, "path": path,
            "disposition": disposition, "reason": reason}


def plan_with(coverage, obligations=(), problems=()):
    return planning.Plan(coverage=list(coverage), obligations=list(obligations), problems=list(problems))


def found(plan, records):
    return [(item["rule"], item["sequence"], item["paths"][0], item.get("needs"))
            for item in verified_rows.violations(plan, records)]


def test_the_check_is_off_unless_turned_on():
    wrapped = planning.build_plan.__qualname__ != "build_plan"
    assert wrapped == (os.environ.get("CONVERG_CHECK_VERIFIED_ROWS") == "1")


def stored(sequence, device="eos-01", action=EOS, **fields):
    """A stored task record that names its host and action."""
    return {"sequence": sequence, "host": device, "action": action, "fields": fields}


def test_the_floor_rule_names_a_task_with_verified_rows_and_no_obligation_on_its_device():
    process = bgp._make("ios-01", bgp.PROCESS_PRESENT, "", {"local_as": 65001})
    plan = plan_with([row(1, None), row(1, "config.as_number"), row(1, "state"),
                      row(2, None, "unclaimed", "no_subject_in_scope"),
                      row(3, None, device="ios-01", action="cisco.ios.ios_bgp_global")],
                     [process], [("INTENT_CONFLICT", "x")])
    records = [stored(1), stored(2), stored(3, "ios-01", "cisco.ios.ios_bgp_global")]
    assert verified_rows.floor_violations(plan, records) == [{
        "rule": "floor", "sequence": 1, "action": EOS, "device": "eos-01", "category": "bgp",
        "paths": [None, "config.as_number", "state"], "problems": ["INTENT_CONFLICT"]}]
    other = bgp._make("eos-01", bgp.PROCESS_PRESENT, "", {"local_as": 65002})
    assert verified_rows.floor_violations(plan_with(plan.coverage, [process, other]), records) == []
    # Another category's obligation on the same device does not count.
    assert verified_rows.floor_violations(plan_with(plan.coverage, [
        process, replace(other, category="ospf")]), records)[0]["sequence"] == 1


def test_the_leaf_rule_needs_positive_support_for_each_verified_leaf(callback):  # noqa: F811
    records = captured(callback, [global_task("eos", PLAIN, {"neighbor_address": "10.0.0.2", "shutdown": True})])
    plan = planning.build_plan(records, HOSTVARS)
    assert verified_rows.violations(plan, records) == []
    plan.obligations = [item for item in plan.obligations if item.peer != "10.0.0.2"]
    assert found(plan, records) == [("leaf", 1, "config.neighbor[1].neighbor_address", "neighbor"),
                                    ("leaf", 1, "config.neighbor[1].shutdown", "admin_down")]
    # The wrong session kind is no support, and neither is a claim that states another remote AS.
    plan.obligations = [item for item in plan.obligations if item.peer != "10.0.0.9"] + [
        bgp._make("eos-01", bgp.SESSION_ESTABLISHED, "10.0.0.2", {}, bgp.CELL),
        bgp._make("eos-01", bgp.SESSION_ESTABLISHED, "10.0.0.9", {"remote_as": 65010}, bgp.CELL)]
    assert found(plan, records) == [("leaf", 1, "config.neighbor[0].remote_as", "remote_as"),
                                    ("leaf", 1, "config.neighbor[1].shutdown", "admin_down")]
    # A process claim with another AS does not support the task's AS, and then no leaf supports the task row.
    plan.obligations = [bgp._make("eos-01", bgp.PROCESS_PRESENT, "", {"local_as": 65003})]
    assert {(path, need) for _rule, _seq, path, need in found(plan, records)} == {
        (None, "supported_leaf"), ("config.as_number", "process"), ("state", "supported_leaf"),
        ("config.neighbor[0].neighbor_address", "neighbor"), ("config.neighbor[0].remote_as", "remote_as"),
        ("config.neighbor[1].neighbor_address", "neighbor"), ("config.neighbor[1].shutdown", "admin_down")}


def test_the_leaf_rule_never_takes_an_absence_claim_as_support(callback):  # noqa: F811
    records = captured(callback, [global_task("eos", PLAIN, {"neighbor_address": "10.0.0.2", "remote_as": "65002"},
                                              state="replaced")])
    plan = planning.build_plan(records, HOSTVARS)
    absent = [item for item in plan.obligations if item.kind == bgp.NEIGHBOR_UNNAMED_ABSENT]
    assert absent and "10.0.0.2" in absent[0].expected["named"]
    # Being named in the absence claim's exclusions is not a claim about the neighbor.
    plan.obligations = absent
    assert ("leaf", 1, "config.neighbor[1].neighbor_address", "neighbor") in found(plan, records)


def test_a_leaf_without_a_recipe_or_a_readable_value_is_reported():
    plan = plan_with([row(1, None), row(1, "config.router_id"), row(1, "config.neighbor[0].remote_as")],
                     [bgp._make("eos-01", bgp.PROCESS_PRESENT, "", {"local_as": 65002})])
    records = [stored(1, as_number="65002", neighbors=[
        {"neighbor_address": "10.0.0.2", "remote_as": "VALUE_SPECIFIED_IN_NO_LOG_PARAMETER"}])]
    assert found(plan, records) == [("leaf", 1, None, "supported_leaf"),
                                    ("leaf", 1, "config.neighbor[0].remote_as", "cannot_check"),
                                    ("leaf", 1, "config.router_id", "no_recipe")]


def test_the_wrapper_returns_the_same_plan_and_appends_one_line_per_violation(tmp_path):
    bare = plan_with([row(4, None), row(4, "state")])
    target = tmp_path / "found.jsonl"
    calls = []

    def build(records, hostvars, **kwargs):
        calls.append((records, hostvars, kwargs))
        return bare

    checked = verified_rows.checking(build, "tests/unit/x.py::case", str(target))
    records = [stored(4)]
    assert checked(records, {}, preservation_enabled=False) is bare
    assert checked(records, {}) is bare
    assert calls == [(records, {}, {"preservation_enabled": False}), (records, {}, {})]
    lines = [json.loads(line) for line in target.read_text().splitlines()]
    assert [(item["test"], item["plan"], item["rule"], item["sequence"], item["paths"]) for item in lines] == [
        ("tests/unit/x.py::case", 1, "floor", 4, [None, "state"]),
        ("tests/unit/x.py::case", 1, "leaf", 4, [None]), ("tests/unit/x.py::case", 1, "leaf", 4, ["state"]),
        ("tests/unit/x.py::case", 2, "floor", 4, [None, "state"]),
        ("tests/unit/x.py::case", 2, "leaf", 4, [None]), ("tests/unit/x.py::case", 2, "leaf", 4, ["state"])]
    # A clean plan writes nothing, and a failure inside the check is recorded, never raised.
    clean = tmp_path / "clean.jsonl"
    assert verified_rows.checking(lambda *a, **k: plan_with([]), "t", str(clean))([], {}).coverage == []
    assert not clean.exists()
    verified_rows.checking(lambda *a, **k: object(), "t", str(clean))([], {})
    assert json.loads(clean.read_text())["rule"] == "checker_error"


def _families(*entries):
    from test_bgp_verified_rows import families

    return ("eos-01", "arista.eos.eos_bgp_address_family", families(*entries))


def _forced(plan, sequence, prefix):
    """The plan with each selector row of one family forced to verified."""
    for item in plan.coverage:
        if (item["sequence"] == sequence and item["path"] and item["path"].startswith(f"{prefix}.")
                and item["path"].count(".") == 2):
            item.update(disposition="verified", reason=None)
    return plan


GROUP_6 = {"afi": "ipv6", "vrf": "BLUE", "neighbor": [{"peer": "PG6", "activate": True}]}
REAL_6 = {"afi": "ipv6", "vrf": "BLUE", "neighbor": [{"peer": "10.1.0.2", "activate": True}]}


def test_a_family_selector_needs_a_supported_entry_of_its_own_family(callback):  # noqa: F811
    # The second task activates a real peer in ipv6 BLUE, so the cell has an obligation. The first
    # task's ipv6 BLUE family names only a group, so its own entries support nothing.
    records = captured(callback, [_families({"afi": "ipv4", "neighbor": [{"peer": "10.0.0.8", "activate": True}]},
                                            GROUP_6), _families(REAL_6)])
    plan = planning.build_plan(records, HOSTVARS)
    assert verified_rows.violations(plan, records) == []
    _forced(plan, 1, "config.address_family[1]")
    assert {(path, need) for _rule, sequence, path, need in found(plan, records) if sequence == 1} == {
        ("config.address_family[1].afi", "family_entry"), ("config.address_family[1].vrf", "family_entry")}


def test_a_family_selector_with_its_own_supported_entry_is_not_reported(callback):  # noqa: F811
    own = {**GROUP_6, "neighbor": [*GROUP_6["neighbor"], {"peer": "10.1.0.3", "activate": True}]}
    records = captured(callback, [_families({"afi": "ipv4", "neighbor": [{"peer": "10.0.0.8", "activate": True}]},
                                            own), _families(REAL_6)])
    plan = planning.build_plan(records, HOSTVARS)
    _forced(plan, 1, "config.address_family[1]")
    assert verified_rows.violations(plan, records) == []


def test_a_vrf_entry_name_needs_a_supported_neighbor_inside_it_or_the_process_claim_of_its_cell(callback):  # noqa: F811
    blue = {"vrf": "BLUE", "neighbor": [{"neighbor_address": "10.1.0.9", "remote_as": "65019"}]}
    records = captured(callback, [global_task("eos", PLAIN, vrfs=[blue])])
    plan = planning.build_plan(records, HOSTVARS)
    assert verified_rows.violations(plan, records) == []
    blue_cell = bgp.CELL.from_dict({**bgp.CELL.to_dict(), "vrf": "BLUE"})
    # A supported neighbor inside the VRF entry supports its name without the process claim.
    full = list(plan.obligations)
    plan.obligations = [item for item in full if not (item.kind == bgp.PROCESS_PRESENT and item.cell == blue_cell)]
    assert verified_rows.violations(plan, records) == []
    plan.obligations = full
    # Without the neighbor's claims but with the process claim of the VRF cell, the name stays supported.
    kept = [item for item in plan.obligations if item.peer != "10.1.0.9"]
    plan.obligations = kept
    assert ("config.vrfs[0].vrf" not in {path for _rule, _seq, path, _need in found(plan, records)})
    assert any(item.kind == bgp.PROCESS_PRESENT and item.cell == blue_cell for item in kept)
    # Another claim in the cell is not enough once the process claim is gone.
    plan.obligations = [item for item in kept if item.cell != blue_cell] + [
        bgp._make("eos-01", bgp.NEIGHBOR_ACTIVATED, "10.1.0.7", {}, blue_cell)]
    assert ("leaf", 1, "config.vrfs[0].vrf", "vrf_entry") in found(plan, records)


def _derivations(tmp_path, name):
    target = tmp_path / f"{name}.jsonl"
    bare = plan_with([row(4, None)])
    verified_rows.checking(lambda *a, **k: bare, "t", str(target))([], {})
    return {json.loads(line)["derivation"] for line in target.read_text().splitlines()}


def test_each_finding_says_whether_the_plan_used_the_product_derivation(tmp_path, monkeypatch):
    from ansible_collections.converg.verify.plugins.plugin_utils import categories, obligations

    assert _derivations(tmp_path, "product") == {"product"}
    with monkeypatch.context() as patch:
        patch.setattr(obligations, "derive", lambda intents: [])
        assert _derivations(tmp_path, "derive") == {"replaced"}
    with monkeypatch.context() as patch:
        patch.setitem(categories.REGISTRY, "bgp", replace(bgp.CATEGORY, name="bgp"))
        assert _derivations(tmp_path, "entry") == {"replaced"}
    with monkeypatch.context() as patch:
        patch.setitem(categories.REGISTRY, "extra", bgp.CATEGORY)
        assert _derivations(tmp_path, "added") == {"replaced"}
    # Restored, the derivation is the product's again, and a checker error says so too.
    assert _derivations(tmp_path, "restored") == {"product"}
    target = tmp_path / "error.jsonl"
    verified_rows.checking(lambda *a, **k: object(), "t", str(target))([], {})
    assert json.loads(target.read_text())["derivation"] == "product"


# Hand-made proof rows, built without the product's row factory, so a fault shared by the factory
# and the checker cannot hide itself.
def proof(field, value, peer="10.0.0.2", temporal="point", polarity=None, cell=bgp.CELL, device="eos-01",
          ceiling="point", witness=None):
    from ansible_collections.converg.verify.plugins.plugin_utils import contract as c

    return c.Row(c.SubjectKey(device, cell, peer), field, c.Equals(value), polarity or c.Polarity.ASSERTED,
                 temporal, ceiling, f"hand-made / {field}", witness=witness)


def up_row(**options):
    """An Established proof over an interval: a stable state row with the age witness and its ceiling."""
    return proof("state", "Established", temporal="stable", ceiling="interval", witness="age", **options)


def claim(kind, *rows, peer="10.0.0.2", expected=None, cell=bgp.CELL, device="eos-01"):
    from ansible_collections.converg.verify.plugins.plugin_utils.records import Obligation

    return Obligation(obligation_id=f"{kind}-{peer}", device=device, kind=kind, peer=peer,
                      expected=expected or {}, cell=cell, category="bgp", rows=tuple(rows))


SHUT_2 = "config.neighbor[0]"
SHUT_RECORD = [{"sequence": 1, "host": "eos-01", "action": EOS, "fields": {"as_number": "65002", "neighbors": [
    {"neighbor_address": "10.0.0.2", "remote_as": "65002", "shutdown": True}]}}]
SHUT_ROWS = [row(1, None), row(1, "config.as_number"), row(1, f"{SHUT_2}.neighbor_address"),
             row(1, f"{SHUT_2}.remote_as"), row(1, f"{SHUT_2}.shutdown"), row(1, "state")]
PROCESS = claim(bgp.PROCESS_PRESENT, proof("local_as", 65002, peer=""), peer="", expected={"local_as": 65002})
# A sampled state row without a witness has the `points` ceiling, as the product builds it.
REMOTE, ADMIN = proof("remote_as", 65002), proof("state", "Idle (Admin)", temporal="samples", ceiling="points")


def admin_down(*rows, **options):
    return claim(bgp.SESSION_ADMIN_DOWN, *rows, expected={"remote_as": 65002}, **options)


def test_the_leaf_rule_reads_the_proof_rows_of_each_obligation():
    assert found(plan_with(SHUT_ROWS, [PROCESS, admin_down(REMOTE, ADMIN)]), SHUT_RECORD) == []
    cases = {
        # The state row tests Idle, which a connection failure also shows; it is no admin-down proof.
        "idle": ([REMOTE, proof("state", "Idle", temporal="samples")], {}, {"shutdown": "admin_down"}),
        # The right state over a single point is not the sampled admin-down proof.
        "point": ([REMOTE, proof("state", "Idle (Admin)")], {}, {"shutdown": "admin_down"}),
        # Keep the sampled proof's ceiling while forging only its temporal policy.
        "point-with-points-ceiling": ([REMOTE, replace(ADMIN, temporal="point")], {},
                                     {"shutdown": "admin_down"}),
        # The obligation names 10.0.0.2, but its rows read 10.0.0.9.
        "other-peer": ([proof("remote_as", 65002, peer="10.0.0.9"),
                        proof("state", "Idle (Admin)", peer="10.0.0.9", temporal="samples")], {},
                       {"neighbor_address": "neighbor", "remote_as": "remote_as", "shutdown": "admin_down"}),
        # The expected remote AS stays, but no row compares it.
        "no-remote-row": ([ADMIN], {}, {"remote_as": "remote_as"}),
        # The state row is gone.
        "no-state-row": ([REMOTE], {}, {"shutdown": "admin_down"}),
        # A remote AS row with another number, and a row that is not asserted.
        "other-as": ([proof("remote_as", 65003), ADMIN], {}, {"remote_as": "remote_as"}),
        "string-as": ([proof("remote_as", "65002"), ADMIN], {}, {"remote_as": "remote_as"}),
        # The rows are right, but the obligation's header names another peer.
        "other-header": ([REMOTE, ADMIN], {"peer": "10.0.0.9"},
                         {"neighbor_address": "neighbor", "remote_as": "remote_as", "shutdown": "admin_down"}),
    }
    # The right rows under the wrong claim kind prove no shutdown.
    wrong_kind = claim(bgp.SESSION_ESTABLISHED, REMOTE, ADMIN, expected={"remote_as": 65002})
    assert found(plan_with(SHUT_ROWS, [PROCESS, wrong_kind]), SHUT_RECORD) == [
        ("leaf", 1, f"{SHUT_2}.shutdown", "admin_down")]
    for name, (rows, options, needs) in cases.items():
        plan = plan_with(SHUT_ROWS, [PROCESS, admin_down(*rows, **options)])
        assert {path: need for _rule, _seq, path, need in found(plan, SHUT_RECORD)} == {
            f"{SHUT_2}.{leaf}": need for leaf, need in needs.items()}, name
    # A process claim whose row states another AS, or a row on another field, does not support the AS.
    for wrong in (proof("local_as", 65003, peer=""), proof("remote_as", 65002, peer="")):
        process = claim(bgp.PROCESS_PRESENT, wrong, peer="", expected={"local_as": 65002})
        assert ("leaf", 1, "config.as_number", "process") in found(
            plan_with(SHUT_ROWS, [process, admin_down(REMOTE, ADMIN)]), SHUT_RECORD)


def test_an_absence_claim_about_the_exact_peer_never_supports_its_address():
    from ansible_collections.converg.verify.plugins.plugin_utils import contract as c

    coverage = [row(1, None), row(1, f"{SHUT_2}.neighbor_address"), row(1, "state")]
    record = [{**SHUT_RECORD[0], "fields": {"as_number": "65002", "neighbors": [{"neighbor_address": "10.0.0.2"}]}}]
    absent = [
        claim(bgp.NEIGHBOR_ABSENT, proof("present", False, polarity=c.Polarity.ABSENT)),
        claim(bgp.SESSION_NOT_ESTABLISHED, proof("state", "Established", polarity=c.Polarity.ABSENT)),
        # An absence kind never proves presence, even with an asserted row.
        claim(bgp.NEIGHBOR_ABSENT, REMOTE),
        # A positive kind whose only row is an absence row proves no presence either.
        claim(bgp.NEIGHBOR_CONFIGURED, proof("remote_as", 65002, polarity=c.Polarity.ABSENT)),
    ]
    for item in absent:
        assert ("leaf", 1, f"{SHUT_2}.neighbor_address", "neighbor") in found(plan_with(coverage, [item]), record)
    present = claim(bgp.NEIGHBOR_CONFIGURED, REMOTE, expected={"remote_as": 65002})
    assert found(plan_with(coverage, [present]), record) == []


def test_each_coverage_row_must_name_its_stored_task():
    good = plan_with(SHUT_ROWS, [PROCESS, admin_down(REMOTE, ADMIN)])
    assert verified_rows.violations(good, SHUT_RECORD) == []
    # A verified leaf stamped with another device or action is reported, never checked against the task.
    for stamp in ({"device": "ios-01"}, {"action": "cisco.ios.ios_bgp_global"}):
        coverage = [dict(item) for item in SHUT_ROWS]
        coverage[4].update(stamp)
        (origin,) = [item for item in verified_rows.violations(plan_with(coverage, good.obligations), SHUT_RECORD)
                     if item["rule"] == "origin"]
        assert (origin["sequence"], origin["paths"], origin["stored"]) == (1, [f"{SHUT_2}.shutdown"], ["eos-01", EOS])
    # A stored record that names another host makes every row of the task an origin finding.
    record = [{**SHUT_RECORD[0], "host": "eos-02"}]
    findings = verified_rows.violations(good, record)
    assert {item["rule"] for item in findings} == {"origin"}
    assert len(findings) == len(SHUT_ROWS)
    # The first row never decides the task's device: a record without host and action leaves every
    # row of the task unchecked, also one stamped with another device.
    coverage = [dict(item) for item in SHUT_ROWS]
    coverage[4]["device"] = "ios-01"
    bare = [{"sequence": 1, "fields": SHUT_RECORD[0]["fields"]}]
    assert [(item["paths"], item["needs"]) for item in verified_rows.violations(plan_with(coverage, good.obligations), bare)
            if item["rule"] == "origin"] == [([item["path"]], "cannot_check") for item in SHUT_ROWS]


def test_a_vrf_entry_name_is_checked_by_its_stored_name():
    blue, red = (bgp.CELL.from_dict({**bgp.CELL.to_dict(), "vrf": name}) for name in ("BLUE", "RED"))
    fields = {"as_number": "65002", "neighbors": [], "vrfs": ["BLUE", "RED"],
              "vrf_entries": [{"path": "config.vrfs[0]", "vrf": "BLUE"}, {"path": "config.vrfs[1]", "vrf": "RED"}]}
    record = [{"sequence": 1, "host": "eos-01", "action": EOS, "fields": fields}]
    coverage = [row(1, None), row(1, "config.vrfs[0].vrf"), row(1, "config.vrfs[1].vrf")]
    both = [claim(bgp.PROCESS_PRESENT, proof("local_as", 65002, peer="", cell=cell), peer="", cell=cell,
                  expected={"local_as": 65002}) for cell in (blue, red)]
    assert found(plan_with(coverage, both), record) == []
    assert found(plan_with(coverage, both[:1]), record) == [("leaf", 1, "config.vrfs[1].vrf", "vrf_entry")]
    # Without the stored names the entry cannot be told apart from the others.
    bare = [{**record[0], "fields": {key: value for key, value in fields.items() if key != "vrf_entries"}}]
    assert {path: need for _rule, _seq, path, need in found(plan_with(coverage, both), bare) if path} == {
        "config.vrfs[0].vrf": "cannot_check", "config.vrfs[1].vrf": "cannot_check"}


def test_a_malformed_vrf_mapping_is_no_proof_of_a_name_leaf():
    # The record of a genuine capture (empty BLUE, then RED with 10.2.0.9) with a forged mapping:
    # RED at the BLUE entry's path, BLUE at a slot never written, and the RED neighbor's own entry
    # in no mapping. RED's process claim must not verify the name the capture wrote as BLUE.
    red = bgp.CELL.from_dict({**bgp.CELL.to_dict(), "vrf": "RED"})
    neighbor = {"neighbor_address": "10.2.0.9", "remote_as": "65029", "vrf": "RED", "path": "config.vrfs[1].neighbor[0]"}
    fields = {"as_number": "65002", "neighbors": [neighbor], "vrfs": ["BLUE", "RED"],
              "leaf_paths": ["config.as_number", "config.vrfs[0].vrf", "config.vrfs[1].vrf", "state"],
              "vrf_entries": [{"path": "config.vrfs[0]", "vrf": "RED"}, {"path": "config.vrfs[2]", "vrf": "BLUE"}]}
    record = [{"sequence": 1, "host": "eos-01", "action": EOS, "fields": fields}]
    coverage = [row(1, None), row(1, "config.vrfs[0].vrf"), row(1, "config.vrfs[1].vrf", "unclaimed",
                                                                  "no_subject_in_scope")]
    process = claim(bgp.PROCESS_PRESENT, proof("local_as", 65002, peer="", cell=red), peer="", cell=red,
                    expected={"local_as": 65002})
    assert ("leaf", 1, "config.vrfs[0].vrf", "cannot_check") in found(plan_with(coverage, [process]), record)
    # The same name leaf with the honest mapping and no BLUE claim needs one.
    honest = [{**record[0], "fields": {**fields, "vrf_entries": [
        {"path": "config.vrfs[0]", "vrf": "BLUE"}, {"path": "config.vrfs[1]", "vrf": "RED"}]}}]
    assert ("leaf", 1, "config.vrfs[0].vrf", "vrf_entry") in found(plan_with(coverage, [process]), honest)


IOS_ACTION = "cisco.ios.ios_bgp_global"
OPEN_2 = "config.neighbors[0]"
OPEN_RECORD = [{"sequence": 1, "host": "ios-01", "action": IOS_ACTION, "fields": {"as_number": "65001", "neighbors": [
    {"neighbor_address": "10.0.0.2", "shutdown": {"set": False}}]}}]
OPEN_ROWS = [row(1, None, device="ios-01", action=IOS_ACTION), row(1, f"{OPEN_2}.neighbor_address", device="ios-01",
                                                                    action=IOS_ACTION),
             row(1, f"{OPEN_2}.shutdown.set", device="ios-01", action=IOS_ACTION)]


def guarded(item, state):
    """An IOS claim that also reads its neighbor's detail and carries both point guards."""
    from read_fixtures import detail_read

    read = detail_read(item.device, item.peer)
    guards = (proof("graceful_timer", "none", peer=item.peer, device=item.device),
              proof("detail_state", state, peer=item.peer, device=item.device))
    return replace(item, reads=(*item.reads, read.read), rows=(*guards, *item.rows)), read


def guarded_plan(coverage, obligations, reads):
    plan = plan_with(coverage, obligations)
    plan.reads = list(reads)
    return plan


def test_an_ios_shutdown_false_needs_the_no_shutdown_line_claim_as_well():
    from ansible_collections.converg.verify.plugins.plugin_utils import contract as c

    up, read = guarded(claim(bgp.SESSION_ESTABLISHED, up_row(device="ios-01"), device="ios-01"), "Established")
    line, _ = guarded(claim(bgp.NEIGHBOR_NO_SHUTDOWN_LINE, proof("shutdown_line", "none", device="ios-01"),
                            device="ios-01"), "Established")
    line = replace(line, rows=tuple(replace(row, expected=c.OneOf(frozenset({"Established", "Idle"})))
                                    if row.field == "detail_state" else row for row in line.rows))
    assert found(guarded_plan(OPEN_ROWS, [line, up], [read]), OPEN_RECORD) == []
    # The session read alone cannot show that a graceful line is gone.
    assert found(guarded_plan(OPEN_ROWS, [up], [read]), OPEN_RECORD) == [
        ("leaf", 1, f"{OPEN_2}.shutdown.set", "no_shutdown_line")]
    # Without the neighbor detail guards, the configuration and the summary cannot show a running
    # graceful timer (see test_bgp_graceful_timer.py for each guard removed alone).
    bare_up = claim(bgp.SESSION_ESTABLISHED, up_row(device="ios-01"), device="ios-01")
    bare_line = claim(bgp.NEIGHBOR_NO_SHUTDOWN_LINE, proof("shutdown_line", "none", device="ios-01"), device="ios-01")
    assert found(plan_with(OPEN_ROWS, [bare_line, bare_up]), OPEN_RECORD) == [
        ("leaf", 1, f"{OPEN_2}.shutdown.set", "neighbor_detail")]
    # A row that tests another value, or the claim of another peer, is no proof either.
    plain = claim(bgp.NEIGHBOR_NO_SHUTDOWN_LINE, proof("shutdown_line", "plain", device="ios-01"), device="ios-01")
    other = claim(bgp.NEIGHBOR_NO_SHUTDOWN_LINE, proof("shutdown_line", "none", peer="10.0.0.9", device="ios-01"),
                  peer="10.0.0.9", device="ios-01")
    for wrong in (plain, other):
        assert found(guarded_plan(OPEN_ROWS, [wrong, up], [read]), OPEN_RECORD) == [
            ("leaf", 1, f"{OPEN_2}.shutdown.set", "no_shutdown_line")]
    # Without the session claim the leaf still needs it, and the configuration claim is no
    # support for the neighbor's address.
    assert found(plan_with(OPEN_ROWS, [line]), OPEN_RECORD) == [
        ("leaf", 1, None, "supported_leaf"), ("leaf", 1, f"{OPEN_2}.neighbor_address", "neighbor"),
        ("leaf", 1, f"{OPEN_2}.shutdown.set", "established")]


def test_an_eos_shutdown_false_needs_only_the_session_claim():
    record = [{**SHUT_RECORD[0], "fields": {"as_number": "65002", "neighbors": [
        {"neighbor_address": "10.0.0.2", "remote_as": "65002", "shutdown": False}]}}]
    up = claim(bgp.SESSION_ESTABLISHED, REMOTE, up_row(), expected={"remote_as": 65002})
    assert found(plan_with(SHUT_ROWS, [PROCESS, up]), record) == []


def test_a_proof_row_reads_the_record_of_its_own_subject():
    from ansible_collections.converg.verify.plugins.plugin_utils import contract as c

    other_cell = c.Cell.from_dict({"vrf": "BLUE", "afi": "ipv4", "safi": "unicast"})
    # Each reference keeps the row's subject but reads the value from another record or field.
    references = {
        "peer": c.Ref("eos-01", "bgp", bgp.CELL, "10.0.0.9", "state"),
        "device": c.Ref("ios-01", "bgp", bgp.CELL, "10.0.0.2", "state"),
        "cell": c.Ref("eos-01", "bgp", other_cell, "10.0.0.2", "state"),
        "field": c.Ref("eos-01", "bgp", bgp.CELL, "10.0.0.2", "prefixes"),
        "own-key": c.Ref("eos-01", "bgp", bgp.CELL, None, "state"),
    }
    for name, reference in references.items():
        foreign = replace(ADMIN, evidence=reference)
        assert found(plan_with(SHUT_ROWS, [PROCESS, admin_down(REMOTE, foreign)]), SHUT_RECORD) == [
            ("leaf", 1, f"{SHUT_2}.shutdown", "admin_down")], name
        remote = replace(REMOTE, evidence=replace(reference, field="remote_as"))
        assert ("leaf", 1, f"{SHUT_2}.remote_as", "remote_as") in found(
            plan_with(SHUT_ROWS, [PROCESS, admin_down(remote, ADMIN)]), SHUT_RECORD), name


def test_an_established_proof_needs_the_age_witness_and_the_interval_ceiling():
    record = [{**SHUT_RECORD[0], "fields": {"as_number": "65002", "neighbors": [
        {"neighbor_address": "10.0.0.2", "remote_as": "65002", "shutdown": False}]}}]
    incomplete = {
        "no-witness": proof("state", "Established", temporal="stable", ceiling="interval"),
        "point-ceiling": proof("state", "Established", temporal="stable", witness="age"),
        "neither": proof("state", "Established", temporal="stable"),
    }
    for name, state in incomplete.items():
        up = claim(bgp.SESSION_ESTABLISHED, REMOTE, state, expected={"remote_as": 65002})
        assert found(plan_with(SHUT_ROWS, [PROCESS, up]), record) == [
            ("leaf", 1, f"{SHUT_2}.shutdown", "established")], name


# A rejected VRF mapping: the neighbor sits under the BLUE entry's path but is stored in RED. A
# supported RED neighbor must not stand in for the BLUE name, and the neighbor's own leaves have no
# known cell either. A missing mapping is the same.
FORGED_FIELDS = {"as_number": "65002", "vrfs": ["BLUE", "RED"],
                 "vrf_entries": [{"path": "config.vrfs[0]", "vrf": "BLUE"}, {"path": "config.vrfs[1]", "vrf": "RED"}],
                 "leaf_paths": ["config.vrfs[0].vrf", "config.vrfs[1].vrf"],
                 "neighbors": [{"path": "config.vrfs[0].neighbor[0]", "vrf": "RED", "neighbor_address": "10.2.0.9",
                                "remote_as": "65029"}]}


def test_a_rejected_vrf_mapping_leaves_the_name_and_its_neighbors_unchecked():
    red = bgp.CELL.from_dict({**bgp.CELL.to_dict(), "vrf": "RED"})
    configured = claim(bgp.NEIGHBOR_CONFIGURED, proof("remote_as", 65029, peer="10.2.0.9", cell=red), peer="10.2.0.9",
                       cell=red, expected={"remote_as": 65029})
    coverage = [row(1, None), row(1, "config.vrfs[0].vrf"), row(1, "config.vrfs[0].neighbor[0].neighbor_address"),
                row(1, "config.vrfs[0].neighbor[0].remote_as"), row(1, "state")]
    paths = ["config.vrfs[0].neighbor[0].neighbor_address", "config.vrfs[0].neighbor[0].remote_as",
             "config.vrfs[0].vrf"]
    for name, fields in {"forged": FORGED_FIELDS,
                         "missing": {key: value for key, value in FORGED_FIELDS.items() if key != "vrf_entries"}}.items():
        record = [{"sequence": 1, "host": "eos-01", "action": EOS, "fields": fields}]
        assert {path: need for _rule, _seq, path, need in found(plan_with(coverage, [configured]), record)
                if path in paths} == dict.fromkeys(paths, "cannot_check"), name
    # With the honest mapping the RED neighbor sits under the RED entry and supports that name only.
    honest = {**FORGED_FIELDS, "neighbors": [{**FORGED_FIELDS["neighbors"][0], "path": "config.vrfs[1].neighbor[0]"}]}
    record = [{"sequence": 1, "host": "eos-01", "action": EOS, "fields": honest}]
    coverage = [row(1, None), row(1, "config.vrfs[0].vrf"), row(1, "config.vrfs[1].vrf"),
                row(1, "config.vrfs[1].neighbor[0].neighbor_address"), row(1, "config.vrfs[1].neighbor[0].remote_as"),
                row(1, "state")]
    assert found(plan_with(coverage, [configured]), record) == [("leaf", 1, "config.vrfs[0].vrf", "vrf_entry")]



# Stored VRF entries that repeat one path, or that drop a declared name, are not a mapping as
# extraction writes it. The checker must reject them before it builds its lookup, whatever the
# product does, so the name leaf and the neighbor under that path are uncheckable.
REPEATED_FIELDS = {"as_number": "65001", "vrfs": ["BLUE", "RED"],
                   "vrf_entries": [{"path": "config.vrfs[0]", "vrf": "BLUE"}, {"path": "config.vrfs[0]", "vrf": "RED"}],
                   "leaf_paths": ["config.vrfs[0].vrf"],
                   "neighbors": [{"path": "config.vrfs[0].neighbor[0]", "vrf": "RED", "neighbor_address": "10.2.0.9",
                                  "remote_as": "65029"}]}


def test_repeated_or_incomplete_vrf_entries_leave_the_name_and_its_neighbors_unchecked():
    red = bgp.CELL.from_dict({**bgp.CELL.to_dict(), "vrf": "RED"})
    configured = claim(bgp.NEIGHBOR_CONFIGURED, proof("remote_as", 65029, peer="10.2.0.9", cell=red), peer="10.2.0.9",
                       cell=red, expected={"remote_as": 65029})
    coverage = [row(1, None), row(1, "config.vrfs[0].vrf"), row(1, "config.vrfs[0].neighbor[0].neighbor_address"),
                row(1, "config.vrfs[0].neighbor[0].remote_as"), row(1, "state")]
    paths = ["config.vrfs[0].neighbor[0].neighbor_address", "config.vrfs[0].neighbor[0].remote_as",
             "config.vrfs[0].vrf"]
    red_entry = {"path": "config.vrfs[0]", "vrf": "RED"}
    for name, fields in {
            "blue-then-red": REPEATED_FIELDS,
            "identical": {**REPEATED_FIELDS, "vrfs": ["RED"], "vrf_entries": [red_entry, dict(red_entry)]},
            "name-dropped": {**REPEATED_FIELDS, "vrf_entries": [red_entry]},
            "malformed-path": {**REPEATED_FIELDS, "vrfs": ["RED"],
                               "vrf_entries": [red_entry, {"path": ["config.vrfs[1]"], "vrf": "RED"}]},
            # A declared name that is not non-empty text rejects the mapping; it must not raise.
            **{f"declared-{kind}": {**REPEATED_FIELDS, "vrfs": ["RED", bad], "vrf_entries": [red_entry]}
               for kind, bad in {"list": ["RED"], "dict": {"vrf": "RED"}, "none": None, "empty": ""}.items()},
    }.items():
        record = [{"sequence": 1, "host": "eos-01", "action": EOS, "fields": fields}]
        assert {path: need for _rule, _seq, path, need in found(plan_with(coverage, [configured]), record)
                if path in paths} == dict.fromkeys(paths, "cannot_check"), name
    # The one honest entry: the same claim supports the name and the neighbor.
    honest = [{"sequence": 1, "host": "eos-01", "action": EOS,
               "fields": {**REPEATED_FIELDS, "vrfs": ["RED"], "vrf_entries": [red_entry]}}]
    assert found(plan_with(coverage, [configured]), honest) == []
    # A stored name that is not text, or is empty text, would read as the default VRF, where a default
    # process claim holds.
    process = claim(bgp.PROCESS_PRESENT, proof("local_as", 65001, peer=""), peer="", expected={"local_as": 65001})
    # Unhashable stored names must be refused, not raise while checking set membership.
    for name in (None, "", ["RED"], {"vrf": "RED"}):
        unnamed = [{"sequence": 1, "host": "eos-01", "action": EOS, "fields": {
            **REPEATED_FIELDS, "vrfs": [name], "vrf_entries": [{"path": "config.vrfs[0]", "vrf": name}],
            "neighbors": []}}]
        assert ("leaf", 1, "config.vrfs[0].vrf", "cannot_check") in found(
            plan_with([row(1, None), row(1, "config.vrfs[0].vrf"), row(1, "state")], [process]), unnamed), repr(name)

def test_a_record_without_its_host_or_action_leaves_every_row_of_its_task_unchecked():
    good = plan_with(SHUT_ROWS, [PROCESS, admin_down(REMOTE, ADMIN)])
    for bare in ({"sequence": 1, "fields": SHUT_RECORD[0]["fields"]},
                 {"sequence": 1, "host": "eos-01", "fields": SHUT_RECORD[0]["fields"]},
                 {"sequence": 1, "action": EOS, "fields": SHUT_RECORD[0]["fields"]}):
        assert found(good, [bare]) == [("origin", 1, item["path"], "cannot_check") for item in SHUT_ROWS], bare


def test_two_records_with_one_sequence_are_a_finding():
    good = plan_with(SHUT_ROWS, [PROCESS, admin_down(REMOTE, ADMIN)])
    assert found(good, SHUT_RECORD) == []
    other = {**SHUT_RECORD[0], "fields": {"as_number": "65009", "neighbors": []}}
    for records in ([SHUT_RECORD[0], other], [other, SHUT_RECORD[0]], [SHUT_RECORD[0], SHUT_RECORD[0]]):
        assert found(good, records) == [("record", 1, None, "duplicate_sequence")] + [
            ("origin", 1, item["path"], "cannot_check") for item in SHUT_ROWS]


def test_an_admin_down_proof_needs_the_points_ceiling():
    assert found(plan_with(SHUT_ROWS, [PROCESS, admin_down(REMOTE, ADMIN)]), SHUT_RECORD) == []
    for name, state in {"point": replace(ADMIN, ceiling="point"),
                        "interval": replace(ADMIN, ceiling="interval", witness="age")}.items():
        assert found(plan_with(SHUT_ROWS, [PROCESS, admin_down(REMOTE, state)]), SHUT_RECORD) == [
            ("leaf", 1, f"{SHUT_2}.shutdown", "admin_down")], name
