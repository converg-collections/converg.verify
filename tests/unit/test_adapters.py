from __future__ import annotations

import json

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import adapters, bindings
from ansible_collections.converg.verify.plugins.plugin_utils.records import CapturedTask
from vendor_shapes import eos_args, ios_args

IOS_ACTION = "cisco.ios.ios_bgp_global"
EOS_ACTION = "arista.eos.eos_bgp_global"


def _payload(neighbor_key: str, neighbor: dict, state: str = "merged") -> dict:
    return {
        "config": {"as_number": "65001", neighbor_key: [neighbor]},
        "state": state,
    }


def test_supported_actions_have_adapters_and_an_unknown_action_does_not():
    assert adapters.for_action(IOS_ACTION) is not None
    assert adapters.for_action(EOS_ACTION) is not None
    assert adapters.for_action("ansible.builtin.shell") is None


@pytest.mark.parametrize(
    ("action", "validator", "spelling", "peer"),
    [
        (IOS_ACTION, ios_args, "neighbors", "10.100.0.2"),
        (IOS_ACTION, ios_args, "neighbor", "10.100.0.3"),
        (EOS_ACTION, eos_args, "neighbor", "10.100.0.1"),
        (EOS_ACTION, eos_args, "neighbors", "10.100.0.4"),
    ],
)
def test_each_vendor_reads_its_canonical_key_once(action, validator, spelling, peer):
    args = validator(_payload(spelling, {"neighbor_address": peer, "remote_as": "65002"}))

    fields = adapters.for_action(action).extract(args)

    assert len(fields["neighbors"]) == 1
    assert fields["neighbors"][0]["neighbor_address"] == peer
    canonical = "neighbors" if action == IOS_ACTION else "neighbor"
    alias = "neighbor" if action == IOS_ACTION else "neighbors"
    assert f"config.{canonical}[].neighbor_address" in fields["shape"]
    assert f"config.{alias}[].neighbor_address" not in fields["shape"]
    assert adapters.for_action(action).supports(fields) is True
    assert [item.peer for item in adapters.for_action(action).to_intent(
        "router-01", fields, bindings.get(
            adapters.for_action(action).category.name, adapters.for_action(action).platform))] == [
        peer
    ]


@pytest.mark.parametrize(
    ("action", "validator", "payload"),
    [
        (
            IOS_ACTION,
            ios_args,
            _payload("neighbor", {"neighbor_address": "10.100.0.2", "remote_as": "65002"}),
        ),
        (
            EOS_ACTION,
            eos_args,
            _payload("neighbor", {"peer": "10.100.0.1", "remote_as": "65002"}),
        ),
    ],
)
def test_vendor_alias_spellings_produce_one_supported_peer(action, validator, payload):
    adapter = adapters.for_action(action)
    fields = adapter.extract(validator(payload))

    assert adapter.supports(fields) is True
    assert len(fields["neighbors"]) == 1
    assert len(adapter.to_intent(
        "router-01", fields, bindings.get(adapter.category.name, adapter.platform))) == 1


def test_ios_adapter_extracts_neighbor_intent_from_validated_arguments():
    args = ios_args(
        _payload(
            "neighbors",
            {"neighbor_address": "10.100.0.2", "remote_as": "65002"},
        )
    )
    adapter = adapters.for_action(IOS_ACTION)

    fields = adapter.extract(args)
    intents = adapter.to_intent(
        "ios-01", fields, bindings.get(adapter.category.name, adapter.platform))

    assert fields["neighbors"] == [{"neighbor_address": "10.100.0.2", "remote_as": "65002"}]
    assert adapter.supports(fields) is True
    assert len(intents) == 1
    assert intents[0].device == "ios-01"
    assert intents[0].peer == "10.100.0.2"
    assert intents[0].local_as == 65001
    assert intents[0].remote_as == 65002
    assert intents[0].present is True
    assert intents[0].enabled is None


def test_eos_adapter_extracts_neighbor_intent_from_validated_arguments():
    args = eos_args(
        _payload(
            "neighbor",
            {"neighbor_address": "10.100.0.1", "remote_as": "65002"},
        )
    )
    adapter = adapters.for_action(EOS_ACTION)

    fields = adapter.extract(args)
    intents = adapter.to_intent(
        "eos-01", fields, bindings.get(adapter.category.name, adapter.platform))

    assert fields["neighbors"] == [{"neighbor_address": "10.100.0.1", "remote_as": "65002"}]
    assert adapter.supports(fields) is True
    assert len(intents) == 1
    assert intents[0].device == "eos-01"
    assert intents[0].peer == "10.100.0.1"
    assert intents[0].local_as == 65001
    assert intents[0].remote_as == 65002
    assert intents[0].present is True
    assert intents[0].enabled is None


@pytest.mark.parametrize(
    ("shutdown", "expected"),
    [(None, None), ({"set": False}, True), ({"set": True}, False)],
)
def test_ios_shutdown_set_preserves_enabled_tri_state(shutdown, expected):
    neighbor = {"neighbor_address": "10.100.0.2", "remote_as": "65002"}
    if shutdown is not None:
        neighbor["shutdown"] = shutdown
    args = ios_args(_payload("neighbors", neighbor))
    adapter = adapters.for_action(IOS_ACTION)

    intent = adapter.to_intent(
        "ios-01", adapter.extract(args), bindings.get(adapter.category.name, adapter.platform))[0]

    assert intent.enabled is expected


@pytest.mark.parametrize(
    ("shutdown", "expected"),
    [(None, None), (False, True), (True, False)],
)
def test_eos_shutdown_preserves_enabled_tri_state(shutdown, expected):
    neighbor = {"neighbor_address": "10.100.0.1", "remote_as": "65002"}
    if shutdown is not None:
        neighbor["shutdown"] = shutdown
    args = eos_args(_payload("neighbor", neighbor))
    adapter = adapters.for_action(EOS_ACTION)

    intent = adapter.to_intent(
        "eos-01", adapter.extract(args), bindings.get(adapter.category.name, adapter.platform))[0]

    assert intent.enabled is expected


@pytest.mark.parametrize(
    "action,validator,key",
    [(IOS_ACTION, ios_args, "neighbors"), (EOS_ACTION, eos_args, "neighbor")],
)
def test_merged_state_is_supported(action, validator, key):
    fields = adapters.for_action(action).extract(
        validator(_payload(key, {"neighbor_address": "10.100.0.2"}))
    )
    assert adapters.for_action(action).supports(fields) is True


@pytest.mark.parametrize("state", ["deleted", "overridden", "purged"])
@pytest.mark.parametrize(
    "action,validator,key",
    [(IOS_ACTION, ios_args, "neighbors"), (EOS_ACTION, eos_args, "neighbor")],
)
def test_unsupported_states_are_refused(action, validator, key, state):
    fields = adapters.for_action(action).extract(
        validator(_payload(key, {"neighbor_address": "10.100.0.2"}, state=state))
    )
    assert adapters.for_action(action).supports(fields) is False


@pytest.mark.parametrize(
    ("action", "validator", "key", "secret_field", "secret_path"),
    [
        (
            IOS_ACTION,
            ios_args,
            "neighbors",
            {"password_options": {"pass_key": "ios-real-secret"}},
            "config.neighbors[].password_options.pass_key",
        ),
        (
            EOS_ACTION,
            eos_args,
            "neighbor",
            {"encryption_password": {"password": "eos-real-secret"}},
            "config.neighbor[].encryption_password.password",
        ),
    ],
)
def test_real_nested_secrets_are_recorded_as_paths_without_values(
    action, validator, key, secret_field, secret_path
):
    secret = next(iter(next(iter(secret_field.values())).values()))
    neighbor = {"neighbor_address": "10.100.0.2", "remote_as": "65002"}
    neighbor.update(secret_field)
    args = validator(_payload(key, neighbor))
    fields = adapters.for_action(action).extract(args)
    record = CapturedTask(
        sequence=1,
        action=action,
        host="router-01",
        fields=fields,
    )
    recorded_shape = record.to_dict()

    assert secret_path in fields["shape"]
    assert secret not in json.dumps(fields)
    assert secret not in json.dumps(recorded_shape)
    assert secret not in repr(fields)
    assert secret not in repr(recorded_shape)
    assert secret not in repr(record)
    assert adapters.for_action(action).supports(fields) is True


@pytest.mark.parametrize(
    ("action", "validator", "key", "unsupported", "path"),
    [
        (
            IOS_ACTION,
            ios_args,
            "neighbors",
            {"route_maps": [{"name": "BLOCK", "in": True}]},
            "config.neighbors[].route_maps[].name",
        ),
        (
            EOS_ACTION,
            eos_args,
            "neighbor",
            {"peer_group": "TRANSIT"},
            "config.neighbor[].peer_group",
        ),
    ],
)
def test_a_set_nested_unclaimed_field_keeps_supported_claims(action, validator, key, unsupported, path):
    neighbor = {"neighbor_address": "10.100.0.2", "remote_as": "65002"}
    neighbor.update(unsupported)
    fields = adapters.for_action(action).extract(validator(_payload(key, neighbor)))

    assert path in fields["shape"]
    assert adapters.for_action(action).supports(fields) is True


@pytest.mark.parametrize(
    ("action", "key"),
    [(IOS_ACTION, "neighbors"), (EOS_ACTION, "neighbor")],
)
def test_asdot_numbers_are_converted_to_32_bit_values(action, key):
    adapter = adapters.for_action(action)
    fields = adapter.extract(
        {
            "config": {
                "as_number": "1.1",
                key: [{"neighbor_address": "10.100.0.2", "remote_as": "1.10"}],
            },
            "state": "merged",
        }
    )

    assert adapter.supports(fields) is True
    intent = adapter.to_intent(
        "router-01", fields, bindings.get(adapter.category.name, adapter.platform))[0]
    assert intent.local_as == 65537
    assert intent.remote_as == 65546


@pytest.mark.parametrize(
    ("as_number", "remote_as", "field"),
    [
        ("not-an-as", "65002", "config.as_number"),
        ("65001", "1.70000", "config.neighbors[0].remote_as"),
    ],
)
def test_present_but_unparseable_as_numbers_are_not_supported(as_number, remote_as, field):
    adapter = adapters.for_action(IOS_ACTION)
    fields = adapter.extract(
        _payload(
            "neighbors",
            {"neighbor_address": "10.100.0.2", "remote_as": remote_as},
        )
    )
    fields["as_number"] = as_number

    assert adapter.supports(fields) is False
    assert field in adapter.invalid_fields(fields)
    with pytest.raises(adapters.AdapterFieldError, match=field.replace("[", r"\[").replace("]", r"\]")):
        adapter.to_intent(
        "ios-01", fields, bindings.get(adapter.category.name, adapter.platform))


@pytest.mark.parametrize(
    "invalid_neighbor",
    [{"remote_as": "65003"}, {"neighbor_address": "", "remote_as": "65003"}],
)
def test_every_neighbor_entry_must_have_a_nonempty_address(invalid_neighbor):
    adapter = adapters.for_action(IOS_ACTION)
    fields = adapter.extract(
        {
            "config": {
                "as_number": "65001",
                "neighbors": [
                    {"neighbor_address": "10.100.0.2", "remote_as": "65002"},
                    invalid_neighbor,
                ],
            },
            "state": "merged",
        }
    )

    assert adapter.supports(fields) is False
    assert adapter.invalid_fields(fields) == ("config.neighbors[1].neighbor_address",)
    with pytest.raises(adapters.AdapterFieldError, match=r"neighbors\[1\]"):
        adapter.to_intent(
        "ios-01", fields, bindings.get(adapter.category.name, adapter.platform))


# A one-word name such as `Ethernet1` is a peer group name to both modules and devices; the
# peer group tests cover it. An interface with a slash is no group name and stays invalid.
@pytest.mark.parametrize("peer", ["2001:DB8::1", "Ethernet1/1", "010.100.0.2", "10.0.0.256",
                                  " 10.100.0.2", 1234])
@pytest.mark.parametrize("action,key", [(IOS_ACTION, "neighbors"), (EOS_ACTION, "neighbor")])
def test_non_canonical_ipv4_intent_names_the_unsupported_task(peer, action, key):
    from ansible_collections.converg.verify.plugins.plugin_utils import planning

    adapter = adapters.for_action(action)
    fields = adapter.extract(_payload(key, {"neighbor_address": peer, "remote_as": "65002"}))
    task = {"sequence": 1, "action": action, "host": "router-01",
            "task_name": "Configure peer", "fields": fields}
    platform = "cisco.ios.ios" if action == IOS_ACTION else "arista.eos.eos"
    plan = planning.build_plan([task], {"router-01": {"ansible_network_os": platform}})
    assert plan.obligations == []
    assert plan.problems[0][0] == "NO_VERIFIABLE_INTENT"
    assert plan.coverage[0]["reason"] == "no_admission_for_leaf"
    assert any("neighbor_address" in (item["path"] or "") for item in plan.coverage)


@pytest.mark.parametrize("action,key,neighbors,as_number", [
    (IOS_ACTION, "neighbors", [{"neighbor_address": "10.0.0.256", "remote_as": "x-65002",
                                "shutdown": {"set": "maybe"}}, "not-a-dict",
                               {"neighbor_address": "10.0.0.3", "remote_as": "65003"}], "abc"),
    (EOS_ACTION, "neighbor", [{"neighbor_address": "peer-text", "remote_as": "70000.1",
                               "shutdown": "maybe"}], "65001"),
    (IOS_ACTION, "neighbors", [{"neighbor_address": "10.0.0.2", "remote_as": "65002"}], "65001"),
])
def test_withholding_hides_only_invalid_claimed_values_and_keeps_the_same_findings(
        action, key, neighbors, as_number):
    adapter = adapters.for_action(action)
    fields = adapter.extract({"config": {"as_number": as_number, key: neighbors}, "state": "merged"})
    withheld = adapter.withhold_invalid(fields)
    assert adapter.invalid_fields(withheld) == adapter.invalid_fields(fields)
    marker = "VALUE_SPECIFIED_IN_NO_LOG_PARAMETER"
    for invalid in ("abc", "10.0.0.256", "x-65002", "maybe", "peer-text", "70000.1"):
        assert invalid not in json.dumps({k: withheld[k] for k in ("as_number", "neighbors")})
    valid_before = [n for n in fields["neighbors"] if n.get("neighbor_address") == "10.0.0.3"]
    assert valid_before == [n for n in withheld["neighbors"] if n.get("neighbor_address") == "10.0.0.3"]
    if not adapter.invalid_fields(fields):
        assert withheld == fields
    else:
        assert marker in json.dumps(withheld)
