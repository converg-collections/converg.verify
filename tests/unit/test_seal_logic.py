from __future__ import annotations

from dataclasses import replace

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import (
    adapters,
    classify,
    planning,
    spool,
)
from read_fixtures import decide_observations
from support.ledger import anchor_run

IOS_ACTION = "cisco.ios.ios_bgp_global"
EOS_ACTION = "arista.eos.eos_bgp_global"
HOSTVARS = {
    "ios-01": {"ansible_network_os": "cisco.ios.ios"},
    "eos-01": {"ansible_network_os": "arista.eos.eos"},
    "localhost": {},
}


@pytest.fixture(autouse=True)
def _reset_spool():
    spool.close_run()
    spool.clear_capture_failure()
    yield
    spool.close_run()
    spool.clear_capture_failure()


def bgp_task(
    sequence: int,
    host: str,
    peer: str,
    remote_as: str,
    as_number: str,
) -> dict:
    action = IOS_ACTION if host.startswith("ios") else EOS_ACTION
    neighbor_key = "neighbors" if action == IOS_ACTION else "neighbor"
    args = {
        "config": {
            "as_number": as_number,
            neighbor_key: [
                {
                    "neighbor_address": peer,
                    "remote_as": remote_as,
                }
            ],
        },
        "state": "merged",
    }
    adapter = adapters.for_action(action)
    assert adapter is not None
    return {
        "sequence": sequence,
        "action": action,
        "host": host,
        "args_available": True,
        "arg_keys": sorted(args),
        "fields": adapter.extract(args),
    }


def codes(plan: planning.Plan) -> list[str]:
    return [code for code, _detail in plan.problems]


def test_network_hosts_canonicalizes_full_and_short_platform_names():
    assert planning.network_hosts(
        {
            "ios-full": {"ansible_network_os": "cisco.ios.ios"},
            "ios-short": {"ansible_network_os": "ios"},
            "eos-full": {"ansible_network_os": "arista.eos.eos"},
            "eos-short": {"ansible_network_os": "eos"},
            "localhost": {},
        }
    ) == {
        "ios-full": "cisco.ios.ios",
        "ios-short": "cisco.ios.ios",
        "eos-full": "arista.eos.eos",
        "eos-short": "arista.eos.eos",
    }


def test_a_clean_two_vendor_run_plans_both_devices():
    tasks = [
        bgp_task(1, "ios-01", "10.100.0.2", "65002", "65001"),
        bgp_task(2, "eos-01", "10.100.0.1", "65001", "65002"),
    ]

    plan = planning.build_plan(tasks, HOSTVARS)

    assert plan.problems == []
    assert plan.devices == ["eos-01", "ios-01"]
    assert len(plan.obligations) == 6
    assert plan.packs == {
        "eos-01": "arista.eos.eos",
        "ios-01": "cisco.ios.ios",
    }


def test_short_platform_names_select_the_same_packs():
    tasks = [
        bgp_task(1, "ios-short", "10.100.0.2", "65002", "65001"),
        bgp_task(2, "eos-short", "10.100.0.1", "65001", "65002"),
    ]
    hostvars = {
        "ios-short": {"ansible_network_os": "ios"},
        "eos-short": {"ansible_network_os": "eos"},
    }

    plan = planning.build_plan(tasks, hostvars)

    assert plan.problems == []
    assert plan.devices == ["eos-short", "ios-short"]
    assert plan.packs == {
        "eos-short": "arista.eos.eos",
        "ios-short": "cisco.ios.ios",
    }


def test_an_unknown_platform_is_named_and_cannot_be_silently_omitted():
    tasks = [
        bgp_task(1, "ios-01", "10.100.0.2", "65002", "65001"),
        bgp_task(2, "odd-01", "10.100.0.3", "65003", "65001"),
    ]
    tasks[1]["action"] = IOS_ACTION
    tasks[1]["fields"] = adapters.for_action(IOS_ACTION).extract(
        {
            "config": {
                "as_number": "65001",
                "neighbors": [
                    {"neighbor_address": "10.100.0.3", "remote_as": "65003"}
                ],
            },
            "state": "merged",
        }
    )
    hostvars = {
        **HOSTVARS,
        "odd-01": {"ansible_network_os": "acme.router.os"},
    }

    plan = planning.build_plan(tasks, hostvars)

    assert codes(plan) == []
    assert any(item["sequence"] == 2 and item["reason"] == "no_pack_for_platform"
               for item in plan.coverage)
    assert plan.devices == ["ios-01"]


def test_an_unsupported_task_becomes_unclaimed_not_a_silent_skip():
    tasks = [
        bgp_task(1, "ios-01", "10.100.0.2", "65002", "65001"),
        {
            "sequence": 2,
            "action": "ansible.builtin.shell",
            "host": "ios-01",
            "args_available": True,
            "fields": {},
        },
    ]

    plan = planning.build_plan(tasks, HOSTVARS)
    assert codes(plan) == []
    assert plan.coverage[-1]["reason"] == "no_adapter_for_action"


@pytest.mark.parametrize("ignored", [False, True])
def test_a_failed_task_is_an_automation_problem_even_if_ignored(ignored):
    task = bgp_task(1, "ios-01", "10.100.0.2", "65002", "65001")
    task.update(failed=True, ignored=ignored)

    plan = planning.build_plan([task], HOSTVARS)

    assert "AUTOMATION_FAILED" in codes(plan)
    if ignored:
        assert "ignore_errors" in plan.problems[0][1]


def test_a_check_mode_configuration_task_uses_the_verdicts_named_code():
    task = bgp_task(1, "ios-01", "10.100.0.2", "65002", "65001")
    task["check_mode"] = True

    plan = planning.build_plan([task], HOSTVARS)

    assert "CHECK_MODE_ONLY" in codes(plan)
    assert plan.obligations == []


def test_conflicting_intent_becomes_an_intent_conflict_problem():
    tasks = [
        bgp_task(1, "ios-01", "10.100.0.2", "65002", "65001"),
        bgp_task(2, "ios-01", "10.100.0.2", "65003", "65001"),
    ]

    assert "INTENT_CONFLICT" in codes(planning.build_plan(tasks, HOSTVARS))


def test_every_classification_class_has_defined_plan_behavior():
    cases = {
        classify.SUPPORTED_CONFIG: bgp_task(
            1, "ios-01", "10.100.0.2", "65002", "65001"
        ),
        classify.CHECK_MODE_CONFIG: {
            **bgp_task(1, "ios-01", "10.100.0.2", "65002", "65001"),
            "check_mode": True,
        },
        classify.READ_ONLY: {
            "sequence": 1,
            "action": "cisco.ios.ios_facts",
            "host": "ios-01",
        },
        classify.CONVERG_INTERNAL: {
            "sequence": 1,
            "action": "converg.verify.observe",
            "host": "ios-01",
        },
        classify.STRUCTURAL: {
            "sequence": 1,
            "action": "ansible.builtin.include_tasks",
            "host": "ios-01",
        },
        classify.SKIPPED: {
            **bgp_task(1, "ios-01", "10.100.0.2", "65002", "65001"),
            "skipped": True,
        },
        classify.OUT_OF_SCOPE: {
            "sequence": 1,
            "action": "ansible.builtin.debug",
            "host": "localhost",
        },
        classify.AUTOMATION_FAILED: {
            **bgp_task(1, "ios-01", "10.100.0.2", "65002", "65001"),
            "failed": True,
        },
        classify.UNSUPPORTED: {
            "sequence": 1,
            "action": "ansible.builtin.shell",
            "host": "ios-01",
        },
    }
    cases[classify.PLATFORM_CONFLICT] = {
        **bgp_task(1, "eos-01", "10.100.0.2", "65002", "65001"), "host": "ios-01"}
    assert set(cases) == classify.ALL_CLASSES
    expected = {
        classify.SUPPORTED_CONFIG: (set(), True),
        classify.CHECK_MODE_CONFIG: ({"CHECK_MODE_ONLY"}, False),
        classify.READ_ONLY: ({"NO_VERIFIABLE_INTENT"}, False),
        classify.CONVERG_INTERNAL: ({"NO_VERIFIABLE_INTENT"}, False),
        classify.STRUCTURAL: ({"NO_VERIFIABLE_INTENT"}, False),
        classify.SKIPPED: ({"NO_VERIFIABLE_INTENT"}, False),
        classify.OUT_OF_SCOPE: ({"NO_VERIFIABLE_INTENT"}, False),
        classify.AUTOMATION_FAILED: ({"AUTOMATION_FAILED"}, False),
        classify.UNSUPPORTED: ({"NO_VERIFIABLE_INTENT"}, False),
        classify.PLATFORM_CONFLICT: ({"INTEGRITY_FAILED"}, False),
    }

    for klass, record in cases.items():
        task = planning.captured_task(record)
        assert classify.classify(task, planning.network_hosts(HOSTVARS)).klass == klass
        plan = planning.build_plan([record], HOSTVARS)
        expected_codes, has_obligations = expected[klass]
        assert set(codes(plan)) == expected_codes
        assert bool(plan.obligations) is has_obligations


def test_an_empty_capture_is_capture_missing_not_an_empty_plan():
    plan = planning.build_plan([], HOSTVARS)

    assert codes(plan) == ["CAPTURE_MISSING"]
    assert plan.obligations == []


def test_a_playbook_skipped_before_the_capture_opened_is_capture_missing():
    plan = planning.build_plan([bgp_task(1, "ios-01", "10.100.0.2", "65002", "65001")],
                               HOSTVARS, uncaptured_playbooks=["first.yml"])

    assert codes(plan) == ["CAPTURE_MISSING"]
    assert "first.yml" in plan.problems[0][1]
    assert "outside the capture scope" in plan.problems[0][1]
    assert plan.obligations == [] and plan.reads == []


def test_seal_reads_the_skipped_playbooks_from_the_anchored_run_document(tmp_path):
    run = spool.open_run(base_dir=tmp_path, scope={
        "playbooks": ["second.yml"], "opened_by": "second.yml", "skipped_before_open": ["first.yml"]})
    spool.append_task(run, bgp_task(1, "ios-01", "10.100.0.2", "65002", "65001"))

    plan, _ = planning.seal_capture(run, HOSTVARS)

    assert codes(plan) == ["CAPTURE_MISSING"]
    assert "first.yml" in plan.problems[0][1]
    assert plan.obligations == []


def test_an_edited_run_document_is_an_integrity_failure_at_seal(tmp_path):
    run = spool.open_run(base_dir=tmp_path, scope={
        "playbooks": ["second.yml"], "opened_by": "second.yml", "skipped_before_open": ["first.yml"]})
    spool.append_task(run, bgp_task(1, "ios-01", "10.100.0.2", "65002", "65001"))
    path = run.path / "run.json"
    path.write_text(path.read_text().replace('"first.yml"', ''))

    plan, _ = planning.seal_capture(run, HOSTVARS)

    assert codes(plan) == ["INTEGRITY_FAILED"]
    assert plan.obligations == []


def test_sampling_policy_is_stored_in_the_digested_plan():
    plan = planning.build_plan(
        [bgp_task(1, "ios-01", "10.100.0.2", "65002", "65001")],
        HOSTVARS,
    )

    assert plan.to_dict()["sampling_policy"] == {
        "initial_delay": 5.0,
        "interval": 5.0,
        "deadline": 120.0,
        "required_samples": 3,
        "read_timeout": 30.0,
        "clock_skew_bound_seconds": 1.0,
        "clock_drift_bound_ppm": 100,
        "acquisition_budget": 115.0,
        "overall_horizon": 150.0,
    }
    changed_policy = replace(plan, sampling_policy=replace(plan.sampling_policy, interval=6.0))
    assert changed_policy.digest() != plan.digest()


def test_the_plan_has_a_stable_digest():
    tasks = [bgp_task(1, "ios-01", "10.100.0.2", "65002", "65001")]

    assert planning.build_plan(tasks, HOSTVARS).digest() == planning.build_plan(
        tasks, HOSTVARS
    ).digest()


def test_seal_closes_the_capture_and_writes_the_digested_plan_once(tmp_path):
    run = spool.open_run(base_dir=tmp_path)
    spool.append_task(run, bgp_task(1, "ios-01", "10.100.0.2", "65002", "65001"))

    plan, task_count = planning.seal_capture(run, HOSTVARS)
    stored = spool.read_document(run, "plan")

    assert task_count == 1
    assert stored["observation_started_at"] is not None
    assert stored["run_id"] == run.token
    assert stored == {**plan.to_dict(), "digest": plan.digest()}
    assert spool.read_tasks(run, require_sealed=True)
    original = (run.path / "plan.json").read_bytes()
    with pytest.raises(spool.SpoolError, match="already written"):
        planning.seal_capture(run, HOSTVARS)
    assert (run.path / "plan.json").read_bytes() == original


def test_capture_failure_is_a_digested_integrity_problem_with_recovery_advice(tmp_path):
    run = spool.open_run(base_dir=tmp_path)
    spool.append_task(run, bgp_task(1, "ios-01", "10.100.0.2", "65002", "65001"))
    spool.mark_capture_failed(run, "could not record task Configure BGP")

    plan, task_count = planning.seal_capture(run, HOSTVARS)
    decision = decide_observations(plan.obligations, [], plan.problems)

    assert task_count == 1
    assert plan.obligations == []
    assert decision.codes[0] == "INTEGRITY_FAILED"
    detail = next(detail for code, detail in plan.problems if code == "INTEGRITY_FAILED")
    assert "could not record task Configure BGP" in detail
    assert "rerun the playbook" in detail
    assert not (run.path / "seal.json").exists()
    assert spool.read_document(run, "plan")["digest"] == plan.digest()


@pytest.mark.parametrize("shape,missing", [("address_only", "remote_as"), ("second_task", "local_as")])
def test_incomplete_playbook_intent_seals_a_writable_failure(shape, missing, tmp_path, monkeypatch):
    from types import SimpleNamespace

    from ansible.plugins.action import ActionBase
    from ansible_collections.converg.verify.plugins.action import decide, seal

    if shape == "address_only":
        # A shutdown-only entry is claimed from its session state; an entry naming only the
        # address names nothing converg can claim.
        task = bgp_task(1, "ios-01", "10.100.0.2", "65002", "65001")
        task["fields"]["neighbors"][0].pop("remote_as")
        task["fields"]["shape"] = [
            "config.as_number", "config.neighbors[].neighbor_address", "state",
        ]
        task["fields"]["leaf_paths"] = [
            path for path in task["fields"]["leaf_paths"] if not path.endswith(".remote_as")]
        tasks = [task]
    else:
        tasks = [bgp_task(1, "ios-01", "10.100.0.2", "65002", "65001"),
                 bgp_task(2, "ios-01", "10.100.0.3", "65003", "65001")]
        tasks[1]["fields"]["as_number"] = None
        tasks[1]["fields"]["shape"] = [
            field for field in tasks[1]["fields"]["shape"] if field != "config.as_number"
        ]
    run = spool.open_run(base_dir=tmp_path / "spool")
    for task in tasks:
        spool.append_task(run, task)
    monkeypatch.setattr(ActionBase, "run", lambda *a, **kw: {})
    sealer = object.__new__(seal.ActionModule)
    sealer._task = SimpleNamespace(args={})
    result = sealer.run(task_vars={"hostvars": HOSTVARS})
    assert result["converg_devices"] == []
    stored = spool.read_document(run, "plan")
    if shape == "address_only":
        # A neighbor whose remote AS the run never names claims nothing and voids nothing.
        assert stored["problems"] == [] and stored["obligations"] == []
        assert {item["reason"] for item in stored["coverage"] if item["path"] and "neighbors" in item["path"]} == {
            "remote_as_not_named"}
    else:
        assert stored["problems"][0]["code"] == "NO_VERIFIABLE_INTENT"
        assert missing in stored["problems"][0]["detail"]
    decider = object.__new__(decide.ActionModule)
    decider._task = SimpleNamespace(args={"artifact_dir": str(tmp_path / "evidence")})
    anchor_run(run)
    public = decider.run(task_vars={})["converg_result"]
    assert public["status"] == "FAIL"
    assert public["failure_codes"] == ["NO_VERIFIABLE_INTENT"]
    assert list((tmp_path / "evidence").glob("*.json"))


def test_obligation_collision_becomes_a_named_integrity_problem(monkeypatch):
    from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp

    monkeypatch.setattr(bgp, "_identifier", lambda *args: "a" * 16)
    plan = planning.build_plan([bgp_task(1, "ios-01", "10.100.0.2", "65002", "65001")], HOSTVARS)
    assert codes(plan) == ["INTEGRITY_FAILED"]
    assert "identifies both" in plan.problems[0][1]
    assert plan.obligations == []


def test_unexpected_seal_exception_is_a_named_failure(monkeypatch, tmp_path):
    from types import SimpleNamespace

    from ansible.errors import AnsibleError
    from ansible.plugins.action import ActionBase
    from ansible_collections.converg.verify.plugins.action import seal

    spool.open_run(base_dir=tmp_path)
    monkeypatch.setattr(ActionBase, "run", lambda *a, **kw: {})

    def broken(*args):
        raise TypeError("unsafe raw exception text")

    monkeypatch.setattr(planning, "seal_capture", broken)
    plugin = object.__new__(seal.ActionModule)
    plugin._task = SimpleNamespace(args={})
    with pytest.raises(AnsibleError, match="INTEGRITY_FAILED:.*TypeError") as raised:
        plugin.run(task_vars={})
    assert "unsafe raw exception text" not in str(raised.value)


@pytest.mark.parametrize("updates,expected", [
    ({"failed": True}, ["AUTOMATION_FAILED"]),
    ({"unreachable": True}, ["AUTOMATION_FAILED"]),
    ({"skipped": True}, []),
    ({"action": "converg.verify.observe"}, []),
    ({"action": "ansible.builtin.include_tasks"}, []),
])
def test_platform_check_preserves_task_classification(updates, expected):
    good = bgp_task(1, "ios-01", "10.100.0.2", "65002", "65001")
    odd = {**bgp_task(2, "odd-01", "10.100.0.3", "65003", "65001"), **updates}
    plan = planning.build_plan([good, odd], {
        **HOSTVARS, "odd-01": {"ansible_network_os": "junipernetworks.junos.junos"},
    })
    assert codes(plan) == expected
    assert plan.devices == ["ios-01"]


def test_unsupported_platform_is_reported_for_every_task():
    tasks = [bgp_task(i, "odd-01", "10.100.0.3", "65003", "65001") for i in range(1, 21)]
    plan = planning.build_plan(tasks, {"odd-01": {"ansible_network_os": "junos"}})
    assert codes(plan) == ["NO_VERIFIABLE_INTENT"]
    tasks = [item for item in plan.coverage if item["path"] is None]
    assert len(tasks) == 20
    assert all(item["reason"] == "no_pack_for_platform" for item in tasks)
