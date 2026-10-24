from __future__ import annotations

import random

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import adapters
from ansible_collections.converg.verify.plugins.plugin_utils import intent as intent_module
from ansible_collections.converg.verify.plugins.plugin_utils.records import CapturedTask
from vendor_shapes import eos_args, ios_args

IOS_ACTION = "cisco.ios.ios_bgp_global"
EOS_ACTION = "arista.eos.eos_bgp_global"


def config_task(
    sequence: int,
    host: str,
    neighbors: list[dict],
    *,
    action: str = IOS_ACTION,
    as_number: str = "65001",
    state: str = "merged",
    **task_flags,
) -> CapturedTask:
    neighbor_key = "neighbors" if action == IOS_ACTION else "neighbor"
    validator = ios_args if action == IOS_ACTION else eos_args
    args = validator(
        {
            "config": {"as_number": as_number, neighbor_key: neighbors},
            "state": state,
        }
    )
    adapter = adapters.for_action(action)
    assert adapter is not None
    return CapturedTask(
        sequence=sequence,
        action=action,
        host=host,
        fields=adapter.extract(args),
        **task_flags,
    )


def ios_neighbor(remote_as: str = "65002", shutdown: bool | None = None) -> dict:
    neighbor: dict = {
        "neighbor_address": "10.100.0.2",
        "remote_as": remote_as,
    }
    if shutdown is not None:
        neighbor["shutdown"] = {"set": shutdown}
    return neighbor


def test_one_task_yields_one_intent():
    intents = intent_module.compile_intent(
        [config_task(1, "ios-01", [ios_neighbor()])]
    )

    assert len(intents) == 1
    assert intents[0].peer == "10.100.0.2"
    assert intents[0].sources == (1,)


def test_a_later_silent_task_preserves_an_explicit_disable():
    tasks = [
        config_task(1, "ios-01", [ios_neighbor(shutdown=True)]),
        config_task(2, "ios-01", [ios_neighbor()]),
    ]

    intents = intent_module.compile_intent(tasks)

    assert intents[0].enabled is False
    assert intents[0].sources == (1, 2)


def test_a_later_explicit_disable_refines_an_unspecified_state():
    tasks = [
        config_task(1, "ios-01", [ios_neighbor()]),
        config_task(2, "ios-01", [ios_neighbor(shutdown=True)]),
    ]

    intents = intent_module.compile_intent(tasks)

    assert intents[0].enabled is False
    assert intents[0].sources == (1, 2)


def test_silence_in_every_task_preserves_an_unspecified_state():
    tasks = [
        config_task(1, "ios-01", [ios_neighbor()]),
        config_task(2, "ios-01", [ios_neighbor()]),
    ]

    intents = intent_module.compile_intent(tasks)

    assert intents[0].enabled is None
    assert intents[0].sources == (1, 2)


def test_a_later_explicit_enable_replaces_an_explicit_disable():
    tasks = [
        config_task(1, "ios-01", [ios_neighbor(shutdown=True)]),
        config_task(2, "ios-01", [ios_neighbor(shutdown=False)]),
    ]

    intents = intent_module.compile_intent(tasks)

    assert intents[0].enabled is True
    assert intents[0].sources == (1, 2)


def test_two_devices_produce_two_intents():
    tasks = [
        config_task(1, "ios-01", [ios_neighbor()]),
        config_task(
            2,
            "eos-01",
            [{"neighbor_address": "10.100.0.1", "remote_as": "65001"}],
            action=EOS_ACTION,
            as_number="65002",
        ),
    ]

    intents = intent_module.compile_intent(tasks)

    assert {item.device for item in intents} == {"ios-01", "eos-01"}


def test_contradictory_remote_as_names_both_sources_and_is_not_guessed():
    tasks = [
        config_task(1, "ios-01", [ios_neighbor(remote_as="65002")]),
        config_task(2, "ios-01", [ios_neighbor(remote_as="65003")]),
    ]

    with pytest.raises(intent_module.IntentConflict) as error:
        intent_module.compile_intent(tasks)

    message = str(error.value)
    assert "ios-01" in message
    assert "10.100.0.2" in message
    assert "remote_as" in message
    assert "sequences 1 and 2" in message


def test_no_config_tasks_yields_no_intent():
    assert intent_module.compile_intent([]) == []


def test_affected_devices_are_the_devices_with_intent():
    tasks = [
        config_task(1, "ios-01", [ios_neighbor()]),
        config_task(
            2,
            "eos-01",
            [{"neighbor_address": "10.100.0.1", "remote_as": "65001"}],
            action=EOS_ACTION,
            as_number="65002",
        ),
    ]

    intents = intent_module.compile_intent(tasks)

    assert intent_module.affected_devices(intents) == ["eos-01", "ios-01"]


def test_deleted_state_cannot_be_compiled_as_present_intent():
    deleted = config_task(
        1,
        "ios-01",
        [ios_neighbor()],
        state="deleted",
    )

    with pytest.raises(intent_module.IntentCompilationError, match="not supported"):
        intent_module.compile_intent([deleted])


@pytest.mark.parametrize(
    "flag",
    ["failed", "skipped", "unreachable", "check_mode"],
)
def test_non_supported_outcomes_cannot_reach_intent_compilation(flag):
    unsafe = config_task(1, "ios-01", [ios_neighbor()], **{flag: True})

    with pytest.raises(intent_module.IntentCompilationError, match="supported configuration subset"):
        intent_module.compile_intent([unsafe])


def test_unreadable_arguments_cannot_reach_intent_compilation():
    unreadable = config_task(
        1,
        "ios-01",
        [ios_neighbor()],
        args_available=False,
    )

    with pytest.raises(intent_module.IntentCompilationError, match="supported configuration subset"):
        intent_module.compile_intent([unreadable])


def test_unknown_actions_cannot_be_silently_skipped_during_compilation():
    unknown = CapturedTask(sequence=1, action="ansible.builtin.shell", host="ios-01")

    with pytest.raises(intent_module.IntentCompilationError, match="no intent adapter"):
        intent_module.compile_intent([unknown])


def test_compilation_order_is_determined_by_execution_sequence():
    ordered = [
        config_task(1, "ios-01", [ios_neighbor(shutdown=True)]),
        config_task(2, "ios-01", [ios_neighbor(shutdown=False)]),
        config_task(3, "ios-01", [ios_neighbor()]),
    ]
    shuffled = list(ordered)
    random.Random(7).shuffle(shuffled)

    assert intent_module.compile_intent(shuffled) == intent_module.compile_intent(ordered)


def test_assertion_set_serializes_only_an_explicit_block():
    from dataclasses import replace

    item, = intent_module.compile_intent([config_task(1, "ios-01", [ios_neighbor()])])
    original = item.to_dict()
    assert "block" not in original
    assert replace(item, block=None).to_dict() == original
    for dimensions in ([], ["vrf"]):
        rewritten = replace(item, state="replaced", block=dimensions)
        assert rewritten.block == tuple(dimensions)
        assert rewritten.to_dict() == {**original, "state": "replaced", "block": dimensions}
