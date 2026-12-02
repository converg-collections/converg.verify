# SPDX-License-Identifier: GPL-3.0-or-later
"""The proof ledger is bound to the sealed capture it came from.

Offline, the plan keeps the captured record of each traced writer, and reading the plan
compiles those records again: every stored expression and leaf requirement must follow
from them. With the spool, decide reads the sealed task stream itself: each kept record
must be the sealed one, and every sealed task that writes a traced category, or runs a
migrated action, must be in the ledger. Which tasks those are comes from the capture,
never from what the plan still holds.
"""
import hashlib
import json

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import deciding, planning, proof, spool
from test_seal_logic import bgp_task
from test_vrf_leaf_rule import GLOBAL, LEGACY, entry, record, redigest, refused, sealed, vrfs

HOSTS = {"ios-01": {"ansible_network_os": "cisco.ios.ios"}, "ios-02": {"ansible_network_os": "cisco.ios.ios"},
         "eos-01": {"ansible_network_os": "arista.eos.eos"}, "localhost": {}}
SOURCE = "the plan's source ledger does not match the sealed capture"


def line(item):
    return json.dumps(item, sort_keys=True, separators=(",", ":")).encode("utf-8")


def seal_of(records):
    return {"schema_version": "converg.v1", "run_id": "run-1", "record_count": len(records),
            "tasks_sha256": hashlib.sha256(b"".join(line(item) + b"\n" for item in records)).hexdigest()}


def on(host, item):
    return {**item, "host": host}


def plan_of(records):
    return sealed(planning.build_plan(json.loads(json.dumps(records)), HOSTS))


def test_the_plan_keeps_each_traced_writer_with_the_digest_of_its_sealed_line():
    records = [vrfs(1, entry("BLUE", rd="1:1")), bgp_task(2, "eos-01", "10.100.0.1", "65001", "65002"),
               record(3, LEGACY, {"name": "RED", "rd": "2:2", "state": "present"})]
    document = plan_of(records)
    planning.verify_plan(document)
    source = document["proof"]["source"]
    assert source["capture"] == {key: value for key, value in seal_of(records).items()
                                 if key in ("record_count", "tasks_sha256")}
    # The BGP task writes no traced category, so it is not kept.
    assert [item["sequence"] for item in source["records"]] == [1, 3]
    for item in source["records"]:
        original = records[item["sequence"] - 1]
        assert item["sha256"] == hashlib.sha256(line(original)).hexdigest()
        assert item["task"]["action"] == original["action"] and item["task"]["fields"] == json.loads(json.dumps(original["fields"]))
        assert set(item["task"]) == {"action", "host", "inventory_host", "fields", "args_available", "check_mode",
                                     "failed", "skipped", "unreachable"}
    assert planning.verify_source(document, seal_of(records), records) == []


REBUILT = "the stored ledger does not compile from its retained source"


def test_a_ledger_that_does_not_compile_from_its_kept_records_is_refused():
    real = plan_of([vrfs(1, entry("BLUE", rd="1:1"))])
    forged = plan_of([vrfs(1, entry("BLUE", rd="9:9"))])
    # Every ledger result of the forged plan is consistent; only its kept record is the real one.
    forged["proof"]["source"] = real["proof"]["source"]
    refused(forged, REBUILT)


@pytest.mark.parametrize("change", ["dropped", "role"])
def test_a_leaf_requirement_must_follow_from_the_kept_capture_metadata(change):
    document = plan_of([vrfs(1, entry("BLUE", rd="1:1"))])
    metadata = document["proof"]["source"]["records"][0]["task"]["fields"]["proof"]
    if change == "dropped":
        # The kept record no longer declares the rd leaf; the stored leaf still demands rd.
        metadata["leaves"] = [leaf for leaf in metadata["leaves"] if leaf["path"] != "config.vrfs[0].rd"]
    else:
        # The kept record gives the name another role; values and origins stay the same.
        name = next(leaf for leaf in metadata["leaves"] if leaf["path"] == "config.vrfs[0].name")
        assert name["role"] == "identity"
        name["role"] = "value"
    refused(document, REBUILT)


@pytest.mark.parametrize("change", ["missing", "extra", "reordered", "count", "digest"])
def test_the_kept_records_are_exactly_the_ledger_writers(change):
    document = plan_of([vrfs(1, entry("BLUE", rd="1:1")), record(2, LEGACY, {"name": "RED", "rd": "2:2",
                                                                              "state": "present"})])
    source = document["proof"]["source"]
    if change == "missing":
        source["records"].pop()
    elif change == "extra":
        source["records"].append({**source["records"][-1], "sequence": 3})
        source["capture"]["record_count"] = 3
    elif change == "reordered":
        source["records"].reverse()
    elif change == "count":
        source["capture"]["record_count"] = 1
    else:
        source["capture"]["tasks_sha256"] = "z" * 64
    refused(document)


def omitted(records, kept, monkeypatch=None):
    """The plan a consistent rewrite gives: built from `kept` alone, with the real capture."""
    document = plan_of(kept)
    real = plan_of(records)
    if document.get("proof") is not None and real.get("proof") is not None:
        document["proof"]["source"]["capture"] = real["proof"]["source"]["capture"]
    document = redigest(document)
    planning.verify_plan(document)
    return document


@pytest.mark.parametrize("red_host", ["ios-02", "ios-01"])
def test_an_omitted_legacy_writer_is_found_in_the_sealed_capture(red_host):
    blue = vrfs(1, entry("BLUE", rd="1:1"))
    red = on(red_host, record(2, LEGACY, {"name": "RED", "rd": "2:2", "state": "present"}))
    records = [blue, red]
    assert planning.verify_source(plan_of(records), seal_of(records), records) == []
    # RED's device, source record, intents, obligations, reads and coverage are gone.
    document = omitted(records, [blue])
    assert "ios-02" not in document["devices"] and "ios-02" not in document["packs"]
    problems = planning.verify_source(document, seal_of(records), records)
    assert problems and all(item.startswith(SOURCE) for item in problems)
    assert any("task 2" in item for item in problems)


def test_a_migrated_task_on_a_host_the_capture_cannot_place_fails_closed():
    blue = vrfs(1, entry("BLUE", rd="1:1"))
    green = on("ios-09", vrfs(2, entry("GREEN", rd="3:3")))
    records = [blue, green]
    plan = planning.build_plan(json.loads(json.dumps(records)), HOSTS)
    # The planner only names the undeclared host; the capture cannot show its platform.
    assert plan.coverage[-1]["reason"] == "host_not_declared"
    problems = planning.verify_source(sealed(plan), seal_of(records), records)
    assert any(item.startswith(SOURCE) and "task 2" in item for item in problems)


@pytest.mark.parametrize("shape", ["beside_bgp", "alone"])
def test_a_removed_migrated_task_is_found_in_the_sealed_capture(shape):
    bgp = bgp_task(1, "eos-01", "10.100.0.1", "65001", "65002")
    blue = vrfs(2, entry("BLUE", rd="1:1"))
    records = [bgp, blue] if shape == "beside_bgp" else [blue]
    document = plan_of([bgp] if shape == "beside_bgp" else [])
    assert document.get("proof") is None
    problems = planning.verify_source(document, seal_of(records), records)
    assert any(item.startswith(SOURCE) and "no proof section" in item for item in problems)


def test_a_skipped_migrated_task_is_not_a_writer():
    blue = vrfs(1, entry("BLUE", rd="1:1"))
    green = {**vrfs(2, entry("GREEN", rd="3:3")), "skipped": True}
    records = [blue, green]
    assert planning.verify_source(plan_of(records), seal_of(records), records) == []


def test_a_legacy_only_run_is_accepted_as_before():
    records = [bgp_task(1, "ios-01", "10.100.0.2", "65002", "65001"),
               record(2, LEGACY, {"name": "RED", "rd": "2:2", "state": "present"})]
    document = plan_of(records)
    assert document.get("proof") is None
    assert planning.verify_source(document, seal_of(records), records) == []


def test_a_kept_record_must_be_the_sealed_record():
    records = [vrfs(1, entry("BLUE", rd="1:1"))]
    forged = plan_of([vrfs(1, entry("BLUE", rd="9:9"))])
    forged["proof"]["source"]["capture"] = plan_of(records)["proof"]["source"]["capture"]
    # Offline the forged plan is consistent with its own kept record; the seal is not.
    planning.verify_plan(redigest(forged))
    assert any(item.startswith(SOURCE) for item in planning.verify_source(forged, seal_of(records), records))


def sealed_run(base, *records):
    """A real spool run: the records appended, sealed and planned, the documents anchored."""
    run = spool.open_run(base_dir=base)
    for item in records:
        spool.append_task(run, item)
    written = {}
    planning.seal_capture(run, HOSTS, written=written)
    for name in ("seal", "plan"):
        spool.anchor_document(run, name, reported_sha256=written[name])
    return run


def test_decide_reads_the_sealed_stream_and_fails_a_writer_it_cannot_place(tmp_path):
    run = sealed_run(tmp_path / "first", vrfs(1, entry("BLUE", rd="1:1")))
    plan, _fragments, problems = deciding.load_evidence(run)
    assert plan["proof"] is not None and problems == []
    spool.close_run()
    run = sealed_run(tmp_path / "second", vrfs(1, entry("BLUE", rd="1:1")),
                     on("ios-09", vrfs(2, entry("GREEN", rd="3:3"))))
    _plan, _fragments, problems = deciding.load_evidence(run)
    assert [code for code, detail in problems if SOURCE in detail] == ["INTEGRITY_FAILED"]
    assert len(problems) == 1
    spool.close_run()


def test_an_offline_document_without_a_proof_section_yields_no_verified_label():
    document = plan_of([bgp_task(1, "ios-01", "10.100.0.2", "65002", "65001")])
    assert any(item["disposition"] == "verified" for item in document["coverage"])
    reading = planning.read_plan(document)
    assert reading["contract"] == "legacy"
    assert not any(item["disposition"] == "verified" for item in reading["coverage"])
    checked = plan_of([vrfs(1, entry("BLUE", rd="1:1"))])
    reading = planning.read_plan(checked)
    assert (reading["contract"], reading["anchored"]) == (proof.PROOF_VERSION, False)
    assert reading["coverage"] == checked["coverage"]


def test_the_proof_section_has_its_own_version_and_capture_metadata_keeps_v1():
    assert proof.PROOF_VERSION == "converg.proof.v2"
    assert proof.CAPTURE_PROOF_VERSION == "converg.proof.v1"
    assert vrfs(1, entry("BLUE"))["fields"]["proof"]["version"] == "converg.proof.v1"
    document = plan_of([vrfs(1, entry("BLUE", rd="1:1"))])
    assert document["proof"]["version"] == "converg.proof.v2"
    document["proof"]["version"] = "converg.proof.v1"
    refused(document, "unknown proof contract version")
    assert GLOBAL in {item["action"] for item in document["coverage"]}


@pytest.mark.parametrize("sealed_records", ["none", "other_task"])
def test_a_proof_section_must_name_records_the_sealed_capture_holds(sealed_records):
    document = plan_of([vrfs(1, entry("BLUE", rd="1:1"))])
    records = [] if sealed_records == "none" else [bgp_task(1, "eos-01", "10.100.0.1", "65001", "65002")]
    # The sealed capture holds no traced writer, but the plan keeps one.
    problems = planning.verify_source(document, seal_of(records), records)
    assert any(item.startswith(SOURCE) and "task 1 is in the source" in item for item in problems)
