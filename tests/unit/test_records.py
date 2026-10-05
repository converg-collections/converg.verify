from __future__ import annotations

from types import MappingProxyType

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import spool
from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp
from ansible_collections.converg.verify.plugins.plugin_utils.records import (
    Acquisition,
    CapturedTask,
    Obligation,
    Observation,
)
from assertion_fixtures import bgp_intent


@pytest.fixture(autouse=True)
def _reset_spool():
    spool.close_run()
    yield
    spool.close_run()


def test_captured_task_round_trips_through_the_spool(tmp_path):
    original = CapturedTask(
        sequence=1,
        action="cisco.ios.ios_bgp_global",
        host="ios-01",
        play="configure neighbors",
        task_name="merge BGP",
        task_uuid="task-1",
        source="playbook.yml:10",
        timestamp="2026-09-16T21:00:00Z",
        arg_keys=("config", "state"),
        fields={
            "neighbors": [
                {"neighbor_address": "10.100.0.2", "remote_as": "65002"}
            ]
        },
        changed=True,
    )

    serialized = original.to_dict()
    assert isinstance(serialized, dict)
    assert isinstance(serialized["fields"], dict)
    assert isinstance(serialized["fields"]["neighbors"], list)

    run = spool.open_run(base_dir=tmp_path)
    spool.append_task(run, serialized)
    restored = CapturedTask.from_dict(spool.read_tasks(run)[0])

    assert restored == original
    assert restored.play == "configure neighbors"
    assert restored.timestamp == "2026-09-16T21:00:00Z"


def test_captured_task_payload_is_detached_and_recursively_immutable():
    payload = {"neighbors": [{"enabled": False}]}
    record = CapturedTask(sequence=1, action="action", host="host", fields=payload)

    payload["neighbors"][0]["enabled"] = True
    payload["new"] = "outside mutation"

    assert isinstance(record.fields, MappingProxyType)
    assert record.fields["neighbors"][0]["enabled"] is False
    assert "new" not in record.fields
    with pytest.raises(TypeError):
        record.fields["new"] = "inside mutation"
    with pytest.raises(TypeError):
        record.fields["neighbors"][0]["enabled"] = True


def test_obligation_payload_is_detached_and_serializes_to_plain_dicts():
    payload = {"session": {"state": "established"}}
    record = Obligation(
        obligation_id="obligation-1",
        device="ios-01",
        kind="bgp_neighbor",
        peer="10.100.0.2",
        expected=payload,
        cell=bgp.CELL, category=bgp.CATEGORY.name,
    )

    payload["session"]["state"] = "idle"
    serialized = record.to_dict()

    assert record.expected["session"]["state"] == "established"
    assert isinstance(serialized["expected"], dict)
    assert isinstance(serialized["expected"]["session"], dict)
    serialized["expected"]["session"]["state"] = "active"
    assert record.expected["session"]["state"] == "established"


def test_observation_payload_is_detached_and_serializes_to_plain_dicts():
    payload = {"session": {"state": "established"}}
    record = Observation(
        read="read-1",
        device="ios-01",
        pack="ios",
        pack_version="1",
        rounds=(Acquisition(0, payload, {}),),
    )

    payload["session"]["state"] = "idle"
    serialized = record.to_dict()

    assert record.rounds[-1].value["session"]["state"] == "established"
    assert isinstance(serialized["rounds"][0]["value"], dict)
    assert isinstance(serialized["rounds"][0]["value"]["session"], dict)
    serialized["rounds"][0]["value"]["session"]["state"] = "active"
    assert record.rounds[-1].value["session"]["state"] == "established"


@pytest.mark.parametrize("value", [None, True, False])
def test_neighbor_intent_preserves_present_and_enabled_tri_state(value):
    intent = bgp_intent(
        device="ios-01",
        peer="10.100.0.2",
        present=value,
        enabled=value,
        cell=bgp.CELL,
    )

    assert intent.present is value
    assert intent.enabled is value
    stored = {item["attribute"]: item["value"] for item in intent.to_dict()["assertions"]}
    assert stored.get("present") is value
    assert stored.get("enabled") is value
