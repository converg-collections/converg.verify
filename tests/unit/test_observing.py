from __future__ import annotations

import re
import socket
from pathlib import Path

import pytest
from ansible.module_utils.connection import ConnectionError as ModuleConnectionError
from ansible_collections.converg.verify.plugins.action import observe as observe_action
from ansible_collections.converg.verify.plugins.plugin_utils import observing, packs, planning

FIXTURES = Path(__file__).parent / "fixtures"
IOS_COMMAND = "show bgp ipv4 unicast summary"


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
    return (FIXTURES / name).read_text(encoding="utf-8")


def ios_reader(name: str):
    text = ios_text(name)

    def read(command: str, timeout: float) -> str:
        assert command == IOS_COMMAND
        assert timeout == 30.0
        return text

    return read


PLAN_OBLIGATIONS = [
    {
        "obligation_id": "a1",
        "device": "ios-01",
        "kind": "bgp.session.established",
        "peer": "10.100.0.2",
        "expected": {"remote_as": 65002},
        "required_samples": 3,
    },
]


def observe(reader, *, sample_policy=None, obligations=None):
    clock = Clock()
    pack = packs.for_platform("cisco.ios.ios")
    assert pack is not None
    return observing.observe_device(
        "ios-01",
        pack,
        obligations or PLAN_OBLIGATIONS,
        reader,
        policy=sample_policy or policy(),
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
    assert observations[0].value["neighbors"]["10.100.0.2"]["state"] == "Established"
    assert observations[0].error is None


def test_a_down_session_is_sampled_until_the_deadline_then_reported_honestly():
    observations, samples = observe(
        ios_reader("ios_bgp_summary_idle.txt"),
        sample_policy=policy(deadline=2.0, required_samples=3),
    )

    assert observations[0].value["neighbors"]["10.100.0.2"]["state"] == "Idle"
    assert samples == 0
    assert observations[0].samples == 0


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
    assert observations[0].samples == 0
    assert observations[0].value == {}
    assert observations[0].error == "read failed: RuntimeError: connection reset"


def test_an_empty_read_is_successful_and_cannot_be_mistaken_for_a_read_error():
    observations, samples = observe(
        ios_reader("ios_bgp_summary_no_neighbors.txt"),
        sample_policy=policy(deadline=0.0, required_samples=3),
    )

    assert samples == 0
    assert observations[0].value == {"local_as": None, "neighbors": {}}
    assert observations[0].error is None


def test_unparsable_device_output_becomes_an_observation_error():
    observations, samples = observe(
        lambda command, timeout: "% Invalid input",
        sample_policy=policy(deadline=0.0),
    )

    assert samples == 0
    assert observations[0].value == {}
    assert observations[0].error is not None
    assert "could not read bgp_summary" in observations[0].error


def test_only_the_packs_one_summary_command_is_run():
    seen = []

    def recorder(command: str, timeout: float) -> str:
        seen.append((command, timeout))
        if command != IOS_COMMAND:
            raise AssertionError(f"unexpected read {command!r}")
        return ios_text("ios_bgp_summary_established.txt")

    observe(recorder, sample_policy=policy(required_samples=1))

    assert seen == [(IOS_COMMAND, 30.0)]


def test_every_planned_obligation_gets_an_observation():
    obligations = PLAN_OBLIGATIONS + [
        {
            "obligation_id": "b2",
            "device": "ios-01",
            "kind": "bgp.process.present",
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

    assert {item.obligation_id for item in observations} == {"a1", "b2"}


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
        sample_policy=policy(deadline=2.0, required_samples=3),
    )

    assert calls == 3
    assert samples == 1
    assert observations[0].samples == 1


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
    assert observations[0].samples == 3


def test_the_sealed_read_timeout_is_given_to_every_read():
    seen_timeouts = []

    def reader(command: str, timeout: float) -> str:
        seen_timeouts.append(timeout)
        return ios_text("ios_bgp_summary_established.txt")

    observe(
        reader,
        sample_policy=policy(required_samples=1, read_timeout=7.5),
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


def test_observation_document_names_are_valid_and_do_not_embed_inventory_names():
    name = observing.observation_document_name("site-a/ios-01.example.net")

    assert re.fullmatch(r"observations_[0-9a-f]{32}", name)
    assert "ios-01" not in name


def test_two_healthy_reads_then_error_clears_evidence_samples(tmp_path):
    from ansible_collections.converg.verify.plugins.plugin_utils import artifact, verdict
    from ansible_collections.converg.verify.plugins.plugin_utils.records import Obligation

    calls = 0

    def reader(command, timeout):
        nonlocal calls
        calls += 1
        if calls == 3:
            raise RuntimeError("connection reset")
        return ios_text("ios_bgp_summary_established.txt")

    items = [{**PLAN_OBLIGATIONS[0], "obligation_id": "a" * 16}]
    observations, samples = observe(reader, sample_policy=policy(deadline=10, required_samples=3),
                                    obligations=items)
    assert calls == 3
    assert samples == observations[0].samples == 0
    decision = verdict.decide([Obligation(**items[0])], observations, [])
    assert decision.codes == ["OBSERVATION_FAILED"]
    written = artifact.write(tmp_path, "test", decision, {
        "intent": [], "obligations": items,
        "observations": [item.to_dict() for item in observations],
    }, {})
    import json
    assert json.loads(written.path.read_text())["observations"][0]["samples"] == 0


@pytest.mark.parametrize("method", ["plan_reads", "normalize"])
def test_unexpected_pack_exception_is_a_named_observation_failure(method):
    from types import SimpleNamespace

    from ansible_collections.converg.verify.plugins.plugin_utils import verdict
    from ansible_collections.converg.verify.plugins.plugin_utils.records import Obligation

    real = packs.for_platform("cisco.ios.ios")

    def broken(*args):
        raise TypeError("unexpected data")

    pack = SimpleNamespace(name=real.name, version=real.version,
                           plan_reads=real.plan_reads, normalize=real.normalize)
    setattr(pack, method, broken)
    observations, samples = observing.observe_device(
        "ios-01", pack, PLAN_OBLIGATIONS, ios_reader("ios_bgp_summary_established.txt"),
        policy=policy(),
    )
    assert samples == 0
    assert observations[0].error == "pack failed: TypeError: unexpected data"
    result = verdict.decide([Obligation(**PLAN_OBLIGATIONS[0])], observations, [])
    assert result.codes == ["OBSERVATION_FAILED"]
