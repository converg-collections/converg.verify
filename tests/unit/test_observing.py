from __future__ import annotations

import re
import socket
from pathlib import Path

import pytest
from ansible.module_utils.connection import ConnectionError as ModuleConnectionError
from ansible_collections.converg.verify.plugins.action import observe as observe_action
from ansible_collections.converg.verify.plugins.plugin_utils import (
    bindings,
    observing,
    packs,
    planning,
)
from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp
from read_fixtures import decide_observations, substitute_parse
from support.ledger import anchor_run

FIXTURES = Path(__file__).parent / "fixtures"
IOS_COMMAND = "show bgp ipv4 unicast summary"
from read_fixtures import bgp_read


class Clock:
    def __init__(self) -> None:
        self.seconds = 0.0

    def now(self) -> float:
        return self.seconds

    def sleep(self, seconds: float) -> None:
        self.seconds += seconds


def policy(
    *,
    deadline: float = 1.0,
    required_samples: int = 1,
    read_timeout: float = 30.0,
) -> planning.SamplingPolicy:
    return planning.SamplingPolicy(
        initial_delay=0.0,
        interval=1.0,
        deadline=deadline,
        required_samples=required_samples,
        read_timeout=read_timeout,
    )


def ios_text(name: str) -> str:
    # Exercise the sampling fallback. Age certification has separate fixture tests.
    return (FIXTURES / name).read_text(encoding="utf-8").replace("00:01:57", "unknown")


def ios_reader(name: str):
    text = ios_text(name)

    def read(command: str, timeout: float) -> str:
        assert command == IOS_COMMAND
        assert 0 < timeout <= 30.0
        return text

    return read


PLAN_OBLIGATIONS = [
    {
        "obligation_id": "a1",
        "device": "ios-01",
        "kind": "bgp.session.established",
        "category": bgp.CATEGORY.name,
        "cell": bgp.CELL.to_dict(),
        "peer": "10.100.0.2",
        "expected": {"remote_as": 65002},
        "required_samples": 3,
        "reads": [bgp_read().read],
    },
]


def observe(reader, *, sample_policy=None, obligations=None):
    clock = Clock()
    pack = packs.for_platform("cisco.ios.ios")
    assert pack is not None
    selected_policy = sample_policy or policy()
    selected = [{**item, "reads": [bgp_read().read], "required_samples": (
        selected_policy.required_samples if item.get("required_samples") is not None else None)}
                for item in (obligations or PLAN_OBLIGATIONS)]
    return observing.observe_device(
        "ios-01",
        pack,
        selected,
        reader,
        reads=[bgp_read()], policy=selected_policy,
        sleep=clock.sleep,
        now=clock.now,
    )


def test_observing_reuses_the_sampling_policy_sealed_by_planning():
    assert observing.SamplingPolicy is planning.SamplingPolicy


def test_a_healthy_device_is_observed_once_when_one_sample_is_required():
    observations, samples = observe(
        ios_reader("ios_bgp_summary_established.txt"),
        sample_policy=policy(required_samples=1),
    )

    assert samples == 1
    assert observations[0].rounds[-1].value["neighbors"]["10.100.0.2"]["state"] == "Established"
    assert observations[0].error is None


def test_a_down_session_is_sampled_until_the_deadline_then_reported_honestly():
    observations, samples = observe(
        ios_reader("ios_bgp_summary_idle.txt"),
        sample_policy=policy(deadline=3.0, required_samples=3),
    )

    assert observations[0].rounds[-1].value["neighbors"]["10.100.0.2"]["state"] == "Idle"
    assert samples == 3
    assert len(observations[0].rounds) == 3


def test_a_read_error_is_recorded_once_without_a_sample_count():
    calls = 0

    def broken(command: str, timeout: float) -> str:
        nonlocal calls
        calls += 1
        assert command == IOS_COMMAND
        assert timeout == 30.0
        raise RuntimeError("connection reset")

    observations, samples = observe(
        broken,
        sample_policy=policy(deadline=120.0, required_samples=3),
    )

    assert calls == 1
    assert samples == 0
    assert observations[0].rounds == ()
    assert observations[0].error == "read failed: RuntimeError: connection reset"


def test_an_empty_read_is_successful_and_cannot_be_mistaken_for_a_read_error():
    observations, samples = observe(
        ios_reader("ios_bgp_summary_no_neighbors.txt"),
        sample_policy=policy(deadline=1.0, required_samples=1),
    )

    assert samples == 1
    assert observations[0].rounds[-1].value == {
        "local_as": None, "neighbors": {}, "local_as_unreadable": "empty_ios_summary"}
    assert observations[0].error == "observation deadline expired"


def test_unparsable_device_output_becomes_an_observation_error():
    observations, samples = observe(
        lambda command, timeout: "% Invalid input",
        sample_policy=policy(deadline=1.0),
    )

    assert samples == 0
    assert observations[0].rounds == ()
    assert observations[0].error is not None
    assert "could not read bgp.summary" in observations[0].error


def test_only_the_sealed_summary_command_is_run():
    seen = []

    def recorder(command: str, timeout: float) -> str:
        seen.append((command, timeout))
        if command != IOS_COMMAND:
            raise AssertionError(f"unexpected read {command!r}")
        return ios_text("ios_bgp_summary_established.txt")

    observe(recorder, sample_policy=policy(required_samples=1))

    assert seen == [(IOS_COMMAND, 1.0)]


def test_every_sealed_read_gets_one_observation():
    obligations = PLAN_OBLIGATIONS + [
        {
            "obligation_id": "b2",
            "device": "ios-01",
            "kind": "bgp.process.present",
            "category": bgp.CATEGORY.name,
            "cell": bgp.CELL.to_dict(),
            "peer": "",
            "expected": {"local_as": 65001},
            "required_samples": None,
        },
    ]

    observations, _samples = observe(
        ios_reader("ios_bgp_summary_established.txt"),
        sample_policy=policy(required_samples=1),
        obligations=obligations,
    )

    assert [item.read for item in observations] == [bgp_read().read]


def test_healthy_unhealthy_healthy_does_not_count_as_consecutive():
    answers = iter(
        [
            ios_text("ios_bgp_summary_established.txt"),
            ios_text("ios_bgp_summary_idle.txt"),
            ios_text("ios_bgp_summary_established.txt"),
        ]
    )
    calls = 0

    def flapping(command: str, timeout: float) -> str:
        nonlocal calls
        calls += 1
        assert command == IOS_COMMAND
        return next(answers)

    observations, samples = observe(
        flapping,
        sample_policy=policy(deadline=3.0, required_samples=3),
    )

    assert calls == 3
    assert samples == len(observations[0].rounds) == 3
    assert observations[0].error == "observation deadline expired"


def test_three_genuinely_consecutive_healthy_reads_reach_the_requirement():
    calls = 0

    def healthy(command: str, timeout: float) -> str:
        nonlocal calls
        calls += 1
        assert command == IOS_COMMAND
        return ios_text("ios_bgp_summary_established.txt")

    observations, samples = observe(
        healthy,
        sample_policy=policy(deadline=10.0, required_samples=3),
    )

    assert calls == 3
    assert samples == 3
    assert len(observations[0].rounds) == 3


def test_the_sealed_read_timeout_is_given_to_every_read():
    seen_timeouts = []

    def reader(command: str, timeout: float) -> str:
        seen_timeouts.append(timeout)
        return ios_text("ios_bgp_summary_established.txt")

    observe(
        reader,
        sample_policy=policy(deadline=10, required_samples=1, read_timeout=7.5),
    )

    assert seen_timeouts == [7.5]


def test_connection_reader_uses_cliconf_get_and_restores_the_socket_timeout(monkeypatch):
    calls = []
    original_timeout = socket.getdefaulttimeout()

    class FakeConnection:
        def __init__(self, socket_path):
            calls.append(("socket", socket_path))

        def get(self, *, command):
            calls.append(("get", command, socket.getdefaulttimeout()))
            return b""

    monkeypatch.setattr(observe_action, "Connection", FakeConnection)

    assert observe_action._read("/run/ansible.sock", IOS_COMMAND, 7.5) == ""
    assert calls == [
        ("socket", "/run/ansible.sock"),
        ("get", IOS_COMMAND, 7.5),
    ]
    assert socket.getdefaulttimeout() == original_timeout


def test_connection_error_keeps_the_devices_text_and_is_not_an_empty_read(monkeypatch):
    class BrokenConnection:
        def __init__(self, socket_path):
            pass

        def get(self, *, command):
            raise ModuleConnectionError(
                "show nonsense\r\n% Invalid input\r\neos-01#"
            )

    monkeypatch.setattr(observe_action, "Connection", BrokenConnection)

    with pytest.raises(RuntimeError, match="% Invalid input"):
        observe_action._read("/run/ansible.sock", "show nonsense", 30.0)


def test_a_socket_failure_keeps_the_os_error_class_and_number(monkeypatch, tmp_path):
    from ansible.module_utils import connection

    path = tmp_path / "ansible.sock"
    path.write_text("")

    def refused(self, data):
        raise ConnectionRefusedError(111, "Connection refused")

    # Ansible's own Connection wraps the OS error and keeps it as the cause.
    monkeypatch.setattr(connection.Connection, "send", refused)
    with pytest.raises(RuntimeError) as raised:
        observe_action._read(str(path), IOS_COMMAND, 7.5)
    message = str(raised.value)
    assert message.startswith(f"Unable to connect to socket {str(path)!r}.")
    assert message.endswith(" (ConnectionRefusedError, errno 111)")
    assert "Connection refused" not in message


def test_a_connection_error_without_an_os_cause_keeps_its_text(monkeypatch, tmp_path):
    path = tmp_path / "missing.sock"
    with pytest.raises(ModuleConnectionError) as original:
        observe_action.Connection(str(path)).get(command=IOS_COMMAND)
    with pytest.raises(RuntimeError) as raised:
        observe_action._read(str(path), IOS_COMMAND, 7.5)
    assert original.value.__cause__ is None
    assert str(raised.value) == str(original.value)


def test_observation_document_names_are_valid_and_do_not_embed_inventory_names():
    name = observing.observation_document_name("site-a/ios-01.example.net")

    assert re.fullmatch(r"observations_[0-9a-f]{32}", name)
    assert "ios-01" not in name


def test_two_healthy_reads_then_error_retains_only_completed_rounds(tmp_path):
    from ansible_collections.converg.verify.plugins.plugin_utils import artifact
    from ansible_collections.converg.verify.plugins.plugin_utils.records import Obligation

    calls = 0

    def reader(command, timeout):
        nonlocal calls
        calls += 1
        if calls == 3:
            raise RuntimeError("connection reset")
        return ios_text("ios_bgp_summary_established.txt")

    items = [{**PLAN_OBLIGATIONS[0], "obligation_id": "a" * 16}]
    items[0]["rows"] = [row.to_dict() for row in bgp.rows_for(Obligation(**items[0]))]
    observations, samples = observe(reader, sample_policy=policy(deadline=10, required_samples=3),
                                    obligations=items)
    assert calls == 3
    assert samples == len(observations[0].rounds) == 2
    from ios_proof import complete_summary_proof

    item, detail_read, detail = complete_summary_proof(Obligation(**items[0]), observations[0])
    items = [item.to_dict()]
    observations = [*observations, detail]
    decision = decide_observations([item], observations, [])
    assert decision.codes == ["OBSERVATION_FAILED"]
    written = artifact.write(tmp_path, "test", decision, {
        "intent": [], "reads": [bgp_read().to_dict(), detail_read.to_dict()], "obligations": items,
        "observations": [item.to_dict() for item in observations],
    }, {})
    import json
    assert len(json.loads(written.path.read_text())["observations"][0]["rounds"]) == 2


def test_unexpected_pack_exception_is_a_named_observation_failure(monkeypatch):
    from types import SimpleNamespace

    from ansible_collections.converg.verify.plugins.plugin_utils.records import Obligation

    real = packs.for_platform("cisco.ios.ios")

    def broken(*args):
        raise TypeError("unexpected data")

    substitute_parse(monkeypatch, real.platform, broken)
    pack = SimpleNamespace(name=real.name, version=real.version, platform=real.platform)
    observations, samples = observing.observe_device(
        "ios-01", pack, PLAN_OBLIGATIONS, ios_reader("ios_bgp_summary_established.txt"),
        reads=[bgp_read()], policy=policy(),
    )
    assert samples == 0
    assert observations[0].error == "pack failed: TypeError: unexpected data"
    result = decide_observations([Obligation(**PLAN_OBLIGATIONS[0])], observations, [])
    assert result.codes == ["OBSERVATION_FAILED"]


def test_wrong_as_samples_do_not_count_toward_healthy_streak():
    from ansible_collections.converg.verify.plugins.plugin_utils.records import Obligation

    correct = ios_text("ios_bgp_summary_established.txt")
    replies = iter([correct.replace("65002", "65999"), correct.replace("65002", "65999"), correct])
    observed, count = observe(lambda command, timeout: next(replies),
                              sample_policy=policy(deadline=3, required_samples=3))
    assert count == 3
    assert [sample.value["neighbors"]["10.100.0.2"]["remote_as"]
            for sample in observed[0].rounds] == [65999, 65999, 65002]
    decision = decide_observations([Obligation(**PLAN_OBLIGATIONS[0])], observed, [])
    assert decision.status == "FAIL"
    assert decision.codes == ["CONVERGENCE_TIMEOUT"]


def test_late_third_healthy_sample_fails_closed():
    from ansible_collections.converg.verify.plugins.plugin_utils.records import Obligation

    clock = Clock()
    calls = []

    def slow_reader(command, timeout):
        calls.append(timeout)
        clock.sleep(50)
        return ios_text("ios_bgp_summary_established.txt")

    observed, samples = observing.observe_device(
        "ios-01", packs.for_platform("cisco.ios.ios"), PLAN_OBLIGATIONS, slow_reader,
        reads=[bgp_read()], policy=planning.SamplingPolicy(initial_delay=0, interval=0, deadline=120,
                                       read_timeout=60), now=clock.now, sleep=clock.sleep,
    )
    assert clock.seconds == 150
    assert calls == [60, 60, 20]
    assert samples < 3
    assert len(observed[0].rounds) == 2
    result = decide_observations([Obligation(**PLAN_OBLIGATIONS[0])], observed, [])
    assert result.status == "FAIL"
    assert result.codes == ["CONVERGENCE_TIMEOUT"]
    assert "deadline expired" in result.summary


# Queue time consumes only the overall horizon (0 + 120 + 30 = 150 for one device),
# never the device's own budget, which starts at its first read.
@pytest.mark.parametrize("queued,expected_timeouts,expected_error", [
    (115, [30, 30, 25], None),
    (120, [30, 25, 20], None),
    (145, [5], "observation horizon expired before converg finished reading the device"),
    (150, [], "observation horizon expired before converg finished reading the device"),
])
def test_queue_time_consumes_only_the_overall_horizon(monkeypatch, queued, expected_timeouts, expected_error):
    from types import SimpleNamespace

    real = packs.for_platform("cisco.ios.ios")
    substitute_parse(monkeypatch, real.platform, bindings.declared_read(real.platform, "bgp.summary").parse)
    pack = SimpleNamespace(name=real.name, version=real.version, platform=real.platform)
    clock = Clock()
    clock.sleep(queued)
    timeouts = []
    observed, _ = observing.observe_device(
        "ios-01", pack, PLAN_OBLIGATIONS,
        lambda command, timeout: timeouts.append(timeout) or ios_text("ios_bgp_summary_established.txt"),
        reads=[bgp_read()], policy=planning.SamplingPolicy(initial_delay=0, interval=5), started_at=0,
        now=clock.now, sleep=clock.sleep,
    )
    assert timeouts == expected_timeouts
    assert observed[0].error == expected_error


def test_each_read_gets_only_the_remaining_budget(monkeypatch):
    from types import SimpleNamespace

    clock = Clock()
    real = packs.for_platform("cisco.ios.ios")
    substitute_parse(monkeypatch, real.platform, bindings.declared_read(real.platform, "bgp.summary").parse)
    pack = SimpleNamespace(name=real.name, version=real.version, platform=real.platform)
    timeouts = []

    def reader(command, timeout):
        timeouts.append(timeout)
        clock.sleep(8)
        return ios_text("ios_bgp_summary_established.txt")

    observed, count = observing.observe_device(
        "ios-01", pack, PLAN_OBLIGATIONS, reader,
        reads=[bgp_read(), bgp_read()],
        policy=policy(deadline=10, required_samples=1), now=clock.now, sleep=clock.sleep,
    )
    assert timeouts == [10, 2]
    assert count == 0
    assert observed[0].error == "observation deadline expired"


@pytest.mark.parametrize("started", [None, True, "0", float("nan"), float("inf")])
def test_plan_must_supply_a_valid_queue_start(started):
    with pytest.raises(observing.ObservationPlanError, match="observation start time"):
        observing.start_from_plan({"observation_started_at": started})


@pytest.mark.parametrize("stage", ["read", "normalize"])
def test_expired_read_or_normalization_errors_are_timeouts(monkeypatch, stage):
    from types import SimpleNamespace

    clock = Clock()
    real = packs.for_platform("cisco.ios.ios")

    def expire(*args):
        clock.sleep(11)
        raise RuntimeError("late error")

    substitute_parse(monkeypatch, real.platform, expire if stage == "normalize" else bindings.declared_read(real.platform, "bgp.summary").parse)
    pack = SimpleNamespace(name=real.name, version=real.version, platform=real.platform)
    reader = expire if stage == "read" else lambda *args: "output"
    observed, _ = observing.observe_device(
        "ios-01", pack, PLAN_OBLIGATIONS, reader, reads=[bgp_read()], policy=policy(deadline=10),
        now=clock.now, sleep=clock.sleep,
    )
    assert observed[0].error == "observation deadline expired"


def test_read_iteration_cannot_start_a_read_after_expiry():
    clock = Clock()

    class SlowReads(list):
        def __iter__(self):
            clock.sleep(11)
            return super().__iter__()

    calls = []
    observed, _ = observing.observe_device(
        "ios-01", packs.for_platform("cisco.ios.ios"), PLAN_OBLIGATIONS,
        lambda *args: calls.append(args), reads=SlowReads([bgp_read()]),
        policy=policy(deadline=10), now=clock.now, sleep=clock.sleep,
    )
    assert calls == []
    assert observed[0].error == "observation deadline expired"


def test_observe_action_passes_the_sealed_queue_start(monkeypatch, tmp_path):
    from types import SimpleNamespace

    from ansible.plugins.action import ActionBase
    from ansible_collections.converg.verify.plugins.plugin_utils import spool

    spool.close_run()
    run = spool.open_run(base_dir=tmp_path)
    plan = planning.Plan(run_id=run.token, observation_started_at=17,
                         devices=["ios-01"], packs={"ios-01": "cisco.ios.ios"})
    spool.write_document(run, "plan", {**plan.to_dict(), "digest": plan.digest()})
    anchor_run(run)
    monkeypatch.setattr(ActionBase, "run", lambda *args, **kwargs: {})
    seen = []

    def observe(*args, **kwargs):
        seen.append(kwargs.get("started_at"))
        return [], 0

    monkeypatch.setattr(observing, "observe_device", observe)
    plugin = object.__new__(observe_action.ActionModule)
    plugin._task = SimpleNamespace(args={}, delegate_to="ios-01")
    plugin._connection = SimpleNamespace(socket_path="unused")
    try:
        plugin.run(task_vars={})
        assert seen == [17]
    finally:
        spool.close_run()


# An initial delay longer than the deadline is now an invalid policy (its derived
# budget is negative), so the initial wait is capped by the overall horizon instead.
@pytest.mark.parametrize("initial_delay,interval,budget,horizon,error", [
    (20, 0, 0, 10, "observation horizon expired before converg finished reading the device"),
    (0, 20, None, None, "observation deadline expired"),
])
def test_waits_are_capped_by_the_remaining_budget(initial_delay, interval, budget, horizon, error):
    clock = Clock()
    observed, _ = observing.observe_device(
        "ios-01", packs.for_platform("cisco.ios.ios"), PLAN_OBLIGATIONS,
        lambda *args: ios_text("ios_bgp_summary_established.txt"),
        reads=[bgp_read()], policy=planning.SamplingPolicy(
            initial_delay=initial_delay, interval=interval, deadline=10,
            acquisition_budget=budget, overall_horizon=horizon),
        now=clock.now, sleep=clock.sleep,
    )
    assert clock.seconds == 10
    assert observed[0].error == error
