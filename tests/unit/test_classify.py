from __future__ import annotations

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import adapters, classify
from ansible_collections.converg.verify.plugins.plugin_utils.records import CapturedTask
from vendor_shapes import eos_args, ios_args

IOS_ACTION = "cisco.ios.ios_bgp_global"
EOS_ACTION = "arista.eos.eos_bgp_global"
NETWORK_HOSTS = {"ios-01": "cisco.ios.ios", "eos-01": "arista.eos.eos"}


def task(action: str, host: str = "ios-01", **kwargs) -> CapturedTask:
    return CapturedTask(sequence=1, action=action, host=host, **kwargs)


def config_fields(action: str = IOS_ACTION) -> dict:
    key = "neighbors" if action == IOS_ACTION else "neighbor"
    args = {
        "config": {
            "as_number": "65001",
            key: [{"neighbor_address": "10.100.0.2", "remote_as": "65002"}],
        },
        "state": "merged",
    }
    return adapters.for_action(action).extract(args)


def test_a_supported_config_action_is_supported():
    result = classify.classify(task(IOS_ACTION, fields=config_fields()), NETWORK_HOSTS)
    assert result.klass == classify.SUPPORTED_CONFIG


def test_a_known_read_only_action_is_read_only():
    result = classify.classify(task("cisco.ios.ios_facts"), NETWORK_HOSTS)
    assert result.klass == classify.READ_ONLY


def test_a_converg_action_is_internal():
    result = classify.classify(task("converg.verify.observe"), NETWORK_HOSTS)
    assert result.klass == classify.CONVERG_INTERNAL


def test_a_skipped_task_is_skipped():
    result = classify.classify(task(IOS_ACTION, skipped=True), NETWORK_HOSTS)
    assert result.klass == classify.SKIPPED


@pytest.mark.parametrize(
    "action",
    [
        "ansible.builtin.include_tasks",
        "ansible.builtin.import_tasks",
        "ansible.builtin.include_role",
        "ansible.builtin.import_role",
        "ansible.builtin.meta",
    ],
)
def test_include_import_and_meta_actions_are_structural(action):
    result = classify.classify(task(action), NETWORK_HOSTS)
    assert result.klass == classify.STRUCTURAL


@pytest.mark.parametrize(
    "action",
    [
        "ansible.builtin.set_fact",
        "ansible.builtin.shell",
        "ansible.builtin.command",
        "ansible.builtin.raw",
        "ansible.builtin.script",
    ],
)
def test_actions_that_can_hide_or_make_changes_are_unsupported(action):
    result = classify.classify(task(action), NETWORK_HOSTS)
    assert result.klass == classify.UNSUPPORTED
    assert action in result.reason


def test_a_task_on_a_non_network_host_is_out_of_scope():
    result = classify.classify(task("ansible.builtin.shell", host="localhost"), NETWORK_HOSTS)
    assert result.klass == classify.OUT_OF_SCOPE


def test_an_unknown_action_on_a_network_host_is_unsupported_and_names_the_task():
    result = classify.classify(
        task("ansible.builtin.shell", task_name="Reload the router"), NETWORK_HOSTS
    )
    assert result.klass == classify.UNSUPPORTED
    assert "ansible.builtin.shell" in result.reason
    assert "Reload the router" in result.reason


def test_a_supported_action_with_unreadable_arguments_is_unsupported():
    result = classify.classify(task(IOS_ACTION, args_available=False), NETWORK_HOSTS)
    assert result.klass == classify.UNSUPPORTED
    assert "no_log" in result.reason


def test_a_supported_action_in_an_unsupported_state_is_unsupported():
    fields = config_fields()
    fields["state"] = "overridden"
    result = classify.classify(task(IOS_ACTION, fields=fields), NETWORK_HOSTS)
    assert result.klass == classify.UNSUPPORTED
    assert "state (type str)" in result.reason and "overridden" not in result.reason


def test_unparseable_as_numbers_are_unsupported_by_field_name_only():
    fields = config_fields()
    fields["as_number"] = "PRIVATE-AS-VALUE"

    result = classify.classify(task(IOS_ACTION, fields=fields), NETWORK_HOSTS)

    assert result.klass == classify.UNSUPPORTED
    assert "config.as_number" in result.reason
    assert "PRIVATE-AS-VALUE" not in result.reason


def test_a_missing_neighbor_address_is_unsupported_by_index():
    fields = config_fields()
    fields["neighbors"].append({"remote_as": "65003"})

    result = classify.classify(task(IOS_ACTION, fields=fields), NETWORK_HOSTS)

    assert result.klass == classify.UNSUPPORTED
    assert "config.neighbors[1].neighbor_address" in result.reason


def test_a_supported_action_that_extracts_no_intent_is_unsupported():
    fields = adapters.for_action(IOS_ACTION).extract(
        {"config": {"as_number": "65001", "neighbors": []}, "state": "merged"}
    )
    result = classify.classify(task(IOS_ACTION, fields=fields), NETWORK_HOSTS)
    assert result.klass == classify.UNSUPPORTED
    assert IOS_ACTION in result.reason
    assert "no verifiable intent was extracted" in result.reason


@pytest.mark.parametrize(
    ("action", "validator", "neighbor_key", "unsupported", "offending_path"),
    [
        (
            IOS_ACTION,
            ios_args,
            "neighbors",
            {"route_maps": [{"name": "PRIVATE-VALUE", "in": True}]},
            "config.neighbors[].route_maps[].name",
        ),
        (
            EOS_ACTION,
            eos_args,
            "neighbor",
            {"peer_group": "PRIVATE-VALUE"},
            "config.neighbor[].peer_group",
        ),
        (
            IOS_ACTION,
            ios_args,
            "neighbors",
            {"password_options": {"pass_key": "PRIVATE-VALUE"}},
            "config.neighbors[].password_options.pass_key",
        ),
        (
            EOS_ACTION,
            eos_args,
            "neighbor",
            {"encryption_password": {"password": "PRIVATE-VALUE"}},
            "config.neighbor[].encryption_password.password",
        ),
    ],
)
def test_a_real_nested_unsupported_change_names_only_its_path(
    action, validator, neighbor_key, unsupported, offending_path
):
    neighbor = {"neighbor_address": "10.100.0.2", "remote_as": "65002"}
    neighbor.update(unsupported)
    args = validator(
        {
            "config": {"as_number": "65001", neighbor_key: [neighbor]},
            "state": "merged",
        }
    )
    fields = adapters.for_action(action).extract(args)
    host = "ios-01" if action == IOS_ACTION else "eos-01"

    result = classify.classify(task(action, host=host, fields=fields), NETWORK_HOSTS)

    assert result.klass == classify.SUPPORTED_CONFIG
    coverage = classify.coverage_for(task(action, host=host, fields=fields), result)
    unclaimed = [item for item in coverage if item["disposition"] == "unclaimed"]
    assert offending_path.replace("[]", "[0]") in [item["path"] for item in unclaimed]
    assert "PRIVATE-VALUE" not in str(coverage)


def test_an_unreachable_task_is_an_automation_failure_not_an_unknown_action():
    result = classify.classify(
        task("ansible.builtin.shell", unreachable=True, task_name="Reach router"),
        NETWORK_HOSTS,
    )
    assert result.klass == classify.AUTOMATION_FAILED
    assert "unreachable" in result.reason
    assert "Reach router" in result.reason


def test_a_failed_task_is_an_automation_failure_even_when_ignored():
    result = classify.classify(
        task(IOS_ACTION, failed=True, ignored=True, fields=config_fields()), NETWORK_HOSTS
    )
    assert result.klass == classify.AUTOMATION_FAILED
    assert "failed" in result.reason
    assert "ignore_errors" in result.reason


def test_a_failed_converg_action_is_an_automation_failure():
    result = classify.classify(
        task("converg.verify.observe", failed=True), NETWORK_HOSTS
    )

    assert result.klass == classify.AUTOMATION_FAILED
    assert "failed" in result.reason


def test_supported_check_mode_config_is_a_blocking_preview_class():
    checked = task(IOS_ACTION, fields=config_fields(), check_mode=True)

    result = classify.classify(checked, NETWORK_HOSTS)

    assert result.klass == classify.CHECK_MODE_CONFIG
    assert result.klass in classify.BLOCKING_CLASSES
    assert "check mode" in result.reason


def test_an_all_check_mode_run_has_no_compilable_supported_subset():
    checked = [
        task(IOS_ACTION, fields=config_fields(), check_mode=True),
        CapturedTask(
            sequence=2,
            action=EOS_ACTION,
            host="eos-01",
            fields=config_fields(EOS_ACTION),
            check_mode=True,
        ),
    ]
    results = [classify.classify(item, NETWORK_HOSTS) for item in checked]
    supported = [
        item
        for item, result in zip(checked, results, strict=True)
        if result.klass == classify.SUPPORTED_CONFIG
    ]

    assert supported == []
    assert all(result.klass in classify.BLOCKING_CLASSES for result in results)


def test_supported_config_delegated_to_an_unknown_host_is_unsupported():
    result = classify.classify(
        task(
            IOS_ACTION,
            host="localhost",
            delegated_to="localhost",
            fields=config_fields(),
        ),
        NETWORK_HOSTS,
    )
    assert result.klass == classify.UNSUPPORTED
    assert IOS_ACTION in result.reason
    assert "localhost" in result.reason
    assert "network host map" in result.reason


def test_supported_config_with_an_empty_effective_host_is_unsupported():
    result = classify.classify(
        task(IOS_ACTION, host="", fields=config_fields()),
        NETWORK_HOSTS,
    )

    assert result.klass == classify.UNSUPPORTED
    assert IOS_ACTION in result.reason
    assert "effective host ''" in result.reason


def test_delegation_to_a_network_host_is_classified_on_the_effective_host():
    result = classify.classify(
        task(
            IOS_ACTION,
            host="ios-01",
            delegated_to="ios-01",
            fields=config_fields(),
        ),
        NETWORK_HOSTS,
    )
    assert result.klass == classify.SUPPORTED_CONFIG


def test_an_unrendered_delegated_host_is_ambiguous_and_fails_closed():
    result = classify.classify(
        task("ansible.builtin.debug", host="{{ item }}", delegated_to="{{ item }}"),
        NETWORK_HOSTS,
    )
    assert result.klass == classify.UNSUPPORTED
    assert "{{ item }}" in result.reason
    assert "unresolved" in result.reason


@pytest.mark.parametrize(
    ("action", "host", "platform"),
    [(IOS_ACTION, "ios-short", "ios"), (EOS_ACTION, "eos-short", "eos")],
)
def test_short_network_platform_names_are_supported(action, host, platform):
    result = classify.classify(
        task(action, host=host, fields=config_fields(action)), {host: platform}
    )
    assert result.klass == classify.SUPPORTED_CONFIG


def test_an_unknown_short_platform_is_an_explicit_failure():
    result = classify.classify(
        task(IOS_ACTION, host="odd-01", fields=config_fields()), {"odd-01": "oddos"}
    )
    assert result.klass == classify.UNSUPPORTED
    assert "odd-01" in result.reason
    assert "platform (type str)" in result.reason and "oddos" not in result.reason


def test_a_vendor_action_must_match_the_effective_hosts_platform():
    result = classify.classify(task(EOS_ACTION, fields=config_fields(EOS_ACTION)), NETWORK_HOSTS)
    assert result.klass == classify.PLATFORM_CONFLICT
    assert EOS_ACTION in result.reason
    assert "cisco.ios.ios" in result.reason


def test_every_task_gets_exactly_one_class():
    tasks = [
        task(IOS_ACTION, fields=config_fields()),
        task("ansible.builtin.include_tasks"),
        task("ansible.builtin.shell"),
        task("ansible.builtin.debug", host="localhost"),
        task(IOS_ACTION, unreachable=True),
    ]
    results = [classify.classify(item, NETWORK_HOSTS) for item in tasks]
    assert len(results) == len(tasks)
    assert all(result.klass in classify.ALL_CLASSES for result in results)
    assert all(result.reason.strip() for result in results)


def test_every_classification_class_has_a_nonempty_reason():
    cases = [
        task(IOS_ACTION, fields=config_fields()),
        task("cisco.ios.ios_facts"),
        task("converg.verify.observe"),
        task("ansible.builtin.include_tasks"),
        task(IOS_ACTION, skipped=True),
        task("ansible.builtin.debug", host="localhost"),
        task(IOS_ACTION, failed=True, fields=config_fields()),
        task(IOS_ACTION, check_mode=True, fields=config_fields()),
        task("ansible.builtin.shell"),
        task(EOS_ACTION, fields=config_fields(EOS_ACTION)),
    ]

    results = [classify.classify(item, NETWORK_HOSTS) for item in cases]

    assert {result.klass for result in results} == classify.ALL_CLASSES
    assert all(result.reason.strip() for result in results)


def test_delegated_read_only_task_on_inventory_network_host_is_in_scope():
    result = classify.classify(task("ansible.builtin.debug", host="localhost",
                                   inventory_host="ios-01", delegated_to="localhost"), NETWORK_HOSTS)
    assert result.klass == classify.READ_ONLY
