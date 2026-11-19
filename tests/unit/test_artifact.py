from __future__ import annotations

import hashlib
import json
from dataclasses import replace

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import artifact, verdict
from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp
from ansible_collections.converg.verify.plugins.plugin_utils.packs import eos, ios
from ansible_collections.converg.verify.plugins.plugin_utils.records import Finding
from read_fixtures import bgp_read, detail_read, detail_record, record


def a_verdict(
    status: str = "PASS",
    *,
    codes: list[str] | None = None,
    summary: str | None = None,
) -> verdict.Verdict:
    failure_codes = codes if codes is not None else []
    return verdict.Verdict(
        status=status,
        summary=summary or "2 obligations met on 2 devices",
        codes=failure_codes,
        domains=[{"category": bgp.CATEGORY.name, "cell": bgp.CELL.to_dict(),
                  "obligations": 2, "proven": 2}],
        findings=[
            Finding("aaaaaaaaaaaaaaaa", "ios-01", "met"),
            Finding("bbbbbbbbbbbbbbbb", "eos-01", "met"),
        ],
    )


def a_body() -> dict:
    body = {
        "reads": [bgp_read().to_dict(), bgp_read("eos-01", eos.PLATFORM.platform).to_dict()],
        "intent": [
            {
                "device": "ios-01",
                "peer": "10.100.0.2",
                "local_as": 65001,
                "remote_as": 65002,
                "present": True,
                "enabled": True,
                "sources": [1],
            },
            {
                "device": "eos-01",
                "peer": "10.200.0.2",
                "local_as": 65101,
                "remote_as": 65102,
                "present": True,
                "enabled": True,
                "sources": [2],
            },
        ],
        "obligations": [
            {
                "obligation_id": "aaaaaaaaaaaaaaaa",
                "device": "ios-01",
                "kind": "bgp.session.established",
                "category": bgp.CATEGORY.name,
                "cell": bgp.CELL.to_dict(),
                "peer": "10.100.0.2",
                "expected": {"remote_as": 65002},
                "required_samples": 3,
                "reads": [],
            },
            {
                "obligation_id": "bbbbbbbbbbbbbbbb",
                "device": "eos-01",
                "kind": "bgp.session.established",
                "category": bgp.CATEGORY.name,
                "cell": bgp.CELL.to_dict(),
                "peer": "10.200.0.2",
                "expected": {"remote_as": 65102},
                "required_samples": 3,
                "reads": [],
            },
        ],
        "observations": [
            record({
                    "local_as": 65001,
                    "neighbors": {
                        "10.100.0.2": {
                            "state": "Established",
                            "remote_as": 65002,
                            "prefixes": 4,
                        }
                    },
                }, device='ios-01', platform=ios.PLATFORM.platform, count=1).to_dict(),
            record({
                    "local_as": 65101,
                    "neighbors": {
                        "10.200.0.2": {
                            "state": "Established",
                            "remote_as": 65102,
                            "prefixes": 7,
                        }
                    },
                }, device='eos-01', platform=eos.PLATFORM.platform, count=1).to_dict()
        ],
    }

    from ansible_collections.converg.verify.plugins.plugin_utils.records import Obligation
    from assertion_fixtures import bgp_intent
    body["intent"] = [bgp_intent(**item, cell=bgp.CELL).to_dict() for item in body["intent"]]
    body["reads"].append(detail_read().to_dict())
    body["observations"].append(detail_record(count=1).to_dict())
    for item in body["obligations"]:
        if item["device"] == "ios-01":
            item["expected"]["graceful_timer"] = "none"
            item["reads"] = [bgp_read().read, detail_read().read]
        else:
            item["reads"] = [bgp_read("eos-01", eos.PLATFORM.platform).read]
        item["rows"] = [row.to_dict() for row in bgp.rows_for(Obligation(**item))]
    return body


def counts() -> dict[str, int]:
    return {"tasks": 2, "obligations": 2, "observations": 3}


def write_artifact(tmp_path, decision=None):
    return artifact.write(
        tmp_path,
        "run-1",
        decision or a_verdict(),
        a_body(),
        runtime={"ansible_core": "2.20.0", "collection": "converg.verify 0.1.0"},
    )


def test_writing_produces_a_file_and_a_digest(tmp_path):
    written = write_artifact(tmp_path)

    assert written.path.exists()
    assert written.digest == hashlib.sha256(written.path.read_bytes()).hexdigest()


def test_stored_block_expression_validates_dimensions_and_state():
    item = a_body()["intent"][0]
    for state in ("replaced", "overridden"):
        for dimensions in ([], ["vrf"], ["vrf", "afi"]):
            artifact._validate_intent({**item, "state": state, "block": dimensions}, 0)
    for changed in ({"block": []}, {"state": "deleted", "block": []},
                    {"state": "replaced", "block": ["vrf", "vrf"]},
                    {"state": "replaced", "block": ["missing"]},
                    {"state": "replaced", "block": [1]},
                    {"state": "replaced", "block": "vrf"}):
        with pytest.raises(artifact.ArtifactError):
            artifact._validate_intent({**item, **changed}, 0)


def test_stored_empty_key_needs_only_declared_block_attributes(monkeypatch):
    from ansible_collections.converg.verify.plugins.plugin_utils import categories

    item = a_body()["intent"][0]
    item["subject"]["key"] = ""
    monkeypatch.setitem(categories.REGISTRY, "bgp", replace(bgp.CATEGORY, block_attributes=frozenset()))
    with pytest.raises(artifact.ArtifactError, match="key"):
        artifact._validate_intent({**item, "assertions": []}, 0)
    monkeypatch.setitem(categories.REGISTRY, "bgp", replace(bgp.CATEGORY, block_attributes=frozenset({"present"})))
    with pytest.raises(artifact.ArtifactError, match="block attributes"):
        artifact._validate_intent(item, 0)
    item["assertions"] = [entry for entry in item["assertions"] if entry["attribute"] == "present"]
    artifact._validate_intent(item, 0)


def test_the_file_never_contains_its_own_digest(tmp_path):
    written = write_artifact(tmp_path)

    assert written.digest not in written.path.read_text(encoding="utf-8")


def test_writing_twice_refuses_rather_than_overwriting(tmp_path):
    write_artifact(tmp_path)

    with pytest.raises(artifact.ArtifactError):
        write_artifact(tmp_path)


def test_the_file_is_readable_json_with_the_verdict_inside(tmp_path):
    written = write_artifact(tmp_path)

    payload = json.loads(written.path.read_text(encoding="utf-8"))
    assert payload["result"]["status"] == "PASS"
    assert payload["schema_version"]


def test_the_public_result_carries_every_promised_field(tmp_path):
    decision = a_verdict()
    written = write_artifact(tmp_path, decision)

    result = artifact.public_result("run-1", decision, written, counts())

    assert result == {
        "schema_version": "converg.v1",
        "run_id": "run-1",
        "status": "PASS",
        "summary": decision.summary,
        "scope": decision.scope,
        "failure_codes": [],
        "counts": {"tasks": 2, "obligations": 2, "observations": 3},
        "affected_devices": ["eos-01", "ios-01"],
        "vendors": ["arista.eos.eos", "cisco.ios.ios"],
        "artifact": {
            "filename": written.path.name,
            "body_sha256": written.digest,
        },
    }


@pytest.mark.parametrize("case", ["no_preservation", "disabled", "pass", "fail"])
@pytest.mark.parametrize("unclaimed", [False, True])
def test_public_result_matches_bcba925_construction(tmp_path, case, unclaimed):
    from ansible_collections.converg.verify.plugins.plugin_utils import coverage as coverage_record
    from test_coverage import unclaimed_record
    from test_preservation import integrated

    if case == "no_preservation":
        decision, body = a_verdict(), a_body()
    else:
        decision, plan, frag = integrated(
            "Idle" if case == "fail" else "Established", 5, enabled=case != "disabled",
        )
        body = {"reads": plan["reads"], "intent": plan["intents"], "obligations": plan["obligations"],
                "observations": frag["observations"]}
    if unclaimed:
        decision = replace(decision, coverage=[unclaimed_record(device="unclaimed-01")])
    written = artifact.write(tmp_path, "run-1", decision, body, {})
    count = {"tasks": 2, "obligations": len(body["obligations"]),
             "observations": len(body["observations"])}

    # Keep the bcba925 construction independent of the shared projection.
    expected = {
        "schema_version": "converg.v1",
        "run_id": "run-1",
        "status": decision.status,
        "summary": decision.summary,
        "scope": decision.scope,
        "failure_codes": list(decision.codes),
        "counts": {key: count[key] for key in sorted(count)},
        **({"preservation": decision.preservation} if decision.preservation is not None else {}),
        "affected_devices": sorted(
            {finding.device for finding in decision.findings}
            | coverage_record.devices(coverage_record.unclaimed(decision.coverage))
        ),
        "vendors": list(written.vendors),
        "artifact": {"filename": written.path.name, "body_sha256": written.digest},
    }
    public = artifact.public_result("run-1", decision, written, count)
    assert public == expected
    assert json.dumps(public).encode() == json.dumps(expected).encode()


def test_a_passing_result_has_no_failure_codes(tmp_path):
    decision = a_verdict()
    written = write_artifact(tmp_path, decision)

    result = artifact.public_result("run-1", decision, written, counts())

    assert result["failure_codes"] == []


def test_a_failing_result_carries_every_code_in_precedence_order(tmp_path):
    decision = a_verdict(
        "FAIL",
        codes=["CHECK_MODE_ONLY", "STATE_MISMATCH", "CONVERGENCE_TIMEOUT"],
        summary="CHECK_MODE_ONLY: the configuration was only previewed",
    )
    written = write_artifact(tmp_path, decision)

    result = artifact.public_result("run-1", decision, written, counts())

    assert result["failure_codes"] == [
        "CHECK_MODE_ONLY",
        "STATE_MISMATCH",
        "CONVERGENCE_TIMEOUT",
    ]
    assert result["summary"].startswith(result["failure_codes"][0] + ":")


def test_the_file_is_written_with_restricted_permissions(tmp_path):
    written = write_artifact(tmp_path)

    assert written.path.stat().st_mode & 0o777 == 0o600


def test_body_outside_the_normalized_schema_is_refused_without_persisting_secrets(
    tmp_path,
):
    secret = "password 7 08314D5D1A48"
    unsafe_body = a_body()
    unsafe_body["observations"][0] = {
        **unsafe_body["observations"][0],
        "rounds": [],
        "error": f"router bgp 65001; neighbor 10.0.0.2 {secret}",
    }

    with pytest.raises(artifact.ArtifactError, match="body"):
        artifact.write(tmp_path, "run-1", a_verdict(), unsafe_body, runtime={})

    for path in tmp_path.rglob("*"):
        if path.is_file():
            assert secret not in path.read_text(encoding="utf-8")


def test_writing_refuses_a_symlink_without_creating_its_target(tmp_path):
    target = tmp_path / "symlink-target.json"
    path = tmp_path / "converg-run-1.json"
    path.symlink_to(target)

    with pytest.raises(artifact.ArtifactError):
        write_artifact(tmp_path)

    assert not target.exists()


def test_write_reads_back_and_rejects_content_that_does_not_match(
    tmp_path,
    monkeypatch,
):
    monkeypatch.setattr(artifact, "_read_written_bytes", lambda path: b"{}")

    with pytest.raises(artifact.ArtifactError, match="does not match"):
        write_artifact(tmp_path)


def test_altering_one_byte_changes_the_computed_digest(tmp_path):
    written = write_artifact(tmp_path)
    altered = bytearray(written.path.read_bytes())
    altered[-1] ^= 1
    written.path.write_bytes(altered)

    assert hashlib.sha256(written.path.read_bytes()).hexdigest() != written.digest


@pytest.mark.parametrize("state", ["Active", "Connect", "Admin"])
def test_evidence_neighbor_state_must_be_normalized(state, tmp_path):
    body = a_body()
    body["observations"][0]["rounds"][0]["value"]["neighbors"]["10.100.0.2"].update(state=state, prefixes=None)
    with pytest.raises(artifact.ArtifactError, match="state is not normalized"):
        artifact.write(tmp_path, "test", a_verdict(), body, {})


@pytest.mark.parametrize("field", ["intent", "obligations", "observations"])
def test_closed_body_requires_every_field(field, tmp_path):
    body = a_body()
    body.pop(field)
    with pytest.raises(artifact.ArtifactError, match="body has invalid fields"):
        artifact.write(tmp_path, "test", a_verdict(), body, {})


def test_pass_with_failure_codes_is_rejected(tmp_path):
    decision = a_verdict("PASS", codes=["STATE_MISMATCH"], summary="STATE_MISMATCH: bad state")
    with pytest.raises(artifact.ArtifactError, match="passing decision cannot carry failure codes"):
        artifact.write(tmp_path, "test", decision, a_body(), {})


@pytest.mark.parametrize("peer", ["2001:DB8::1", "Ethernet1", "010.100.0.2"])
def test_evidence_neighbor_key_must_be_canonical_ipv4(peer, tmp_path):
    body = a_body()
    neighbors = body["observations"][0]["rounds"][0]["value"]["neighbors"]
    neighbors[peer] = neighbors.pop("10.100.0.2")
    with pytest.raises(artifact.ArtifactError, match="neighbors key must be.*IP"):
        artifact.write(tmp_path, "test", a_verdict(), body, {})


def test_observation_error_does_not_exempt_nonempty_value_from_schema(tmp_path):
    body = a_body()
    body["observations"][0]["error"] = "read failed"
    body["observations"][0]["rounds"][0]["value"] = {"raw": "untrusted device text"}
    with pytest.raises(artifact.ArtifactError, match="value: summary has invalid fields"):
        artifact.write(tmp_path, "test", a_verdict(), body, {})
    assert not list(tmp_path.iterdir())


def test_retained_sample_values_cannot_bypass_evidence_validation(tmp_path):
    body = a_body()
    body["observations"][0]["rounds"][0]["value"] = {"password": "must-not-be-written"}
    with pytest.raises(artifact.ArtifactError, match="rounds"):
        artifact.write(tmp_path, "test", a_verdict(), body, {})
    assert not list(tmp_path.glob("*.json"))
