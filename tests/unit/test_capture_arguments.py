"""Arguments rebuilt from the task when ansible-core returns no `invocation`.

ansible-core 2.21 omits `invocation` unless asked, and netcommon's in-worker module
execution never returns it there. converg then rebuilds an adapter action's arguments
from the task through the vendor's argument spec and the module's own no_log masking.
"""

from __future__ import annotations

import json
import sys
import types
from types import SimpleNamespace

import ansible.release
import pytest
from ansible_collections.converg.verify.plugins.callback import capture as capture_module
from ansible_collections.converg.verify.plugins.plugin_utils import (
    adapters,
    adapting,
    classify,
    planning,
    spool,
)
from direct_execution import run_module

IOS = "cisco.ios.ios_bgp_global"
EOS = "arista.eos.eos_bgp_global"
SECRET = "Pa55-must-not-be-recorded"
INTERNAL = {
    "_ansible_check_mode": False, "_ansible_no_log": False, "_ansible_socket": "/tmp/socket",
    "_ansible_inject_invocation": False, "_ansible_tracebacks_for": [], "_ansible_verbosity": 0,
}
CORE = tuple(int(part) for part in ansible.release.__version__.split(".")[:2])


def _vendors_installed() -> None:
    for action in (IOS, EOS):
        adapter = adapters.for_action(action)
        try:
            __import__(adapter.argspec_module)
        except ModuleNotFoundError as error:
            pytest.skip(f"the vendor collections are not installed: {error}")


class FakeHost:
    def get_name(self) -> str:
        return "device-01"


def make_result(action, args, payload=None, *, no_log=False, loop=None):
    task = SimpleNamespace(
        action=action, resolved_action=action, name="a task", _uuid="uuid-1",
        get_path=lambda: "playbook.yml:10", delegate_to=None, no_log=no_log,
        check_mode=False, loop=loop, args=args,
    )
    return SimpleNamespace(host=FakeHost(), task=task, task_name="a task",
                           result={"changed": True} if payload is None else payload)


@pytest.fixture()
def callback(tmp_path, monkeypatch):
    import vendor_shapes  # noqa: F401  (puts the installed vendor collections on sys.path)

    _vendors_installed()
    monkeypatch.setenv(spool.ENV_BASE_DIR, str(tmp_path))
    spool.close_run()
    instance = capture_module.CallbackModule()
    instance.v2_playbook_on_start(SimpleNamespace(_file_name="playbook.yml"))
    yield instance
    spool.close_run()


def records():
    return spool.read_tasks(spool.require_run())


def spool_text() -> str:
    run = spool.require_run()
    return "".join(path.read_text() for path in run.path.iterdir() if path.is_file())


def ios_task(**neighbor):
    return {"config": {"as_number": "65001", "neighbors": [
        {"neighbor_address": "10.0.0.2", "remote_as": "65002", **neighbor}]}}


PARITY_INPUTS = [
    (IOS, ios_task()),
    (IOS, {"config": {"as_number": 65001, "neighbors": [
        {"neighbor_address": "10.0.0.2", "remote_as": 65002, "shutdown": {"set": "yes"}}]},
        "state": "merged"}),
    (IOS, {"config": {"as_number": "65001", "neighbor": [
        {"neighbor_address": "10.0.0.2", "remote_as": "65002"}]}, "state": "replaced"}),
    (IOS, ios_task(password_options={"pass_key": SECRET}, description=f"peer {SECRET}")),
    (IOS, ios_task(password_options={"pass_key": "65002"})),
    (IOS, {"config": {"as_number": "65001", "bgp": {"router_id": {"address": "1.1.1.1"}},
                      "neighbors": [{"neighbor_address": "10.0.0.2", "remote_as": "65002",
                                     "description": "uplink"}]}}),
    (EOS, {"config": {"as_number": "65002", "neighbor": [
        {"peer": "10.0.0.1", "remote_as": 65001, "shutdown": "no"}]}}),
    (EOS, {"config": {"as_number": "65002", "neighbors": [
        {"neighbor_address": "10.0.0.1", "remote_as": "65001",
         "encryption_password": {"type": 7, "password": SECRET}}]}, "state": "overridden"}),
    (EOS, {"config": {"as_number": "65002", "router_id": "2.2.2.2", "vrfs": [
        {"vrf": "blue", "neighbors": [{"peer": "10.1.0.1", "remote_as": "65003"}]}],
        "neighbor": [{"neighbor_address": "10.0.0.1", "remote_as": "65001"}]}}),
]


@pytest.mark.parametrize("action,args", PARITY_INPUTS)
def test_rebuilt_arguments_record_what_the_module_invocation_records(callback, action, args):
    # Before 2.21 this is the module's native invocation. On 2.21 the flag is seeded
    # the way a netcommon release that passed it through would.
    module_result = run_module(action, args, request_invocation=True)
    assert "invocation" in module_result and not module_result.get("failed")
    callback.v2_runner_on_ok(make_result(action, None, module_result))
    callback.v2_runner_on_ok(make_result(action, {**args, **INTERNAL}))
    from_invocation, rebuilt = records()
    for key in ("args_available", "arg_keys", "fields"):
        assert rebuilt[key] == from_invocation[key], key
    assert rebuilt["args_available"] is True
    assert SECRET not in spool_text()


def test_direct_execution_returns_no_invocation_on_this_core_only_from_2_21(callback):
    module_result = run_module(IOS, ios_task(), request_invocation=False)
    assert ("invocation" in module_result) is (CORE < (2, 21))
    callback.v2_runner_on_ok(make_result(IOS, {**ios_task(), **INTERNAL}, module_result))
    record = records()[0]
    assert record["args_available"] is True
    assert record["fields"]["neighbors"] == [{"neighbor_address": "10.0.0.2", "remote_as": "65002"}]
    assert record["fields"]["state"] == "merged"


@pytest.mark.parametrize("action,args", [
    (IOS, ios_task(password_options={"pass_key": SECRET})),
    (IOS, ios_task(password_options={"pass_key": SECRET}, description=f"backup {SECRET} link")),
    (EOS, {"config": {"as_number": "65002", "neighbor": [
        {"neighbor_address": "10.0.0.1", "remote_as": "65001",
         "encryption_password": {"type": 7, "password": SECRET}}]}}),
])
def test_a_module_no_log_option_never_reaches_the_spool(callback, action, args):
    callback.v2_runner_on_ok(make_result(action, {**args, **INTERNAL}))
    record = records()[0]
    assert record["args_available"] is True
    assert SECRET not in spool_text()
    assert SECRET not in json.dumps(adapting.task_module_arguments(adapters.for_action(action), args))


def test_a_claimed_value_equal_to_a_no_log_option_is_masked_as_the_module_masks_it(callback):
    callback.v2_runner_on_ok(make_result(IOS, ios_task(password_options={"pass_key": "65002"})))
    record = records()[0]
    assert record["fields"]["neighbors"][0]["remote_as"] == "VALUE_SPECIFIED_IN_NO_LOG_PARAMETER"
    task = planning.captured_task(record)
    assert classify.classify(task, {"device-01": "cisco.ios.ios"}).klass == classify.UNSUPPORTED


@pytest.mark.parametrize("payload", [
    {"changed": True},
    {"changed": True, "censored": "the output was hidden because no_log was set"},
])
def test_a_no_log_task_never_has_its_arguments_read(callback, payload):
    callback.v2_runner_on_ok(make_result(IOS, {**ios_task(description=SECRET)}, payload, no_log=True))
    record = records()[0]
    assert record["args_available"] is False
    assert record["arg_keys"] == []
    assert record["fields"] == {}
    assert SECRET not in spool_text()


def test_invalid_arguments_are_withheld_and_the_task_is_an_automation_failure(callback):
    args = {"config": {"as_number": "65001", "neighbors": [
        {"neighbor_address": "10.0.0.2", "remote_as": "65002", "description": SECRET}]},
        "state": "bogus"}
    module_result = run_module(IOS, args, request_invocation=False)
    assert module_result["failed"] is True
    # The result as 2.21 returns it: the module failed and sent no invocation.
    payload = {key: value for key, value in module_result.items() if key != "invocation"}
    callback.v2_runner_on_failed(make_result(IOS, {**args, **INTERNAL}, payload))
    record = records()[0]
    assert record["failed"] is True
    assert record["args_available"] is False
    assert record["fields"] == {}
    assert SECRET not in spool_text()
    task = planning.captured_task(record)
    assert classify.classify(task, {"device-01": "cisco.ios.ios"}).klass == classify.AUTOMATION_FAILED


def test_a_claimed_value_that_cannot_become_intent_is_not_stored_in_clear(callback):
    text = "uplink-key-backup"
    callback.v2_runner_on_ok(make_result(IOS, ios_task(remote_as=text)))
    record = records()[0]
    assert text not in spool_text()
    assert record["fields"]["neighbors"][0]["remote_as"] == "VALUE_SPECIFIED_IN_NO_LOG_PARAMETER"
    result = classify.classify(planning.captured_task(record), {"device-01": "cisco.ios.ios"})
    assert result.klass == classify.UNSUPPORTED
    assert "config.neighbors[0].remote_as" in result.reason


def test_an_adapter_without_a_withholding_rule_keeps_arguments_withheld(callback, monkeypatch):
    adapter = adapters.for_action(IOS)
    monkeypatch.setattr(type(adapter), "withhold_invalid", None, raising=False)
    callback.v2_runner_on_ok(make_result(IOS, ios_task()))
    record = records()[0]
    assert record["args_available"] is False
    assert record["fields"] == {}


def test_a_claimed_field_marked_no_log_refuses_the_rebuild(monkeypatch):
    module = types.ModuleType("converg_test_argspec")
    module.Spec = SimpleNamespace(argument_spec={
        "config": {"type": "dict", "options": {"as_number": {"type": "str", "no_log": True}}},
        "state": {"type": "str", "default": "merged"},
    })
    monkeypatch.setitem(sys.modules, "converg_test_argspec", module)
    adapter = SimpleNamespace(argspec_module="converg_test_argspec", argspec_class="Spec",
                              claimed_fields=("config.as_number", "state"))
    assert adapting.task_module_arguments(adapter, {"config": {"as_number": "65001"}}) is None
    adapter.claimed_fields = ("config.missing", "state")
    assert adapting.task_module_arguments(adapter, {"config": {"as_number": "65001"}}) is None
    adapter.claimed_fields = ("state",)
    assert adapting.task_module_arguments(adapter, {"config": {"as_number": "65001"}}) == {
        "config": {"as_number": "VALUE_SPECIFIED_IN_NO_LOG_PARAMETER"}, "state": "merged"}


def test_modules_with_no_log_options_are_known_to_mask_device_secrets():
    import vendor_shapes  # noqa: F401

    _vendors_installed()
    assert adapting.may_hold_device_secrets(adapters.for_action(IOS)) is True
    assert adapting.may_hold_device_secrets(adapters.for_action(EOS)) is True
    missing = SimpleNamespace(argspec_module="converg_test_absent_module", argspec_class="Spec")
    assert adapting.may_hold_device_secrets(missing) is True


def test_invocation_is_used_whenever_it_is_present(callback):
    payload = {"invocation": {"module_args": {"config": {"as_number": "64999"}, "state": "merged"}},
               "changed": True}
    callback.v2_runner_on_ok(make_result(IOS, ios_task(), payload))
    assert records()[0]["fields"]["as_number"] == "64999"


@pytest.mark.parametrize("hook", ["v2_runner_on_skipped", "v2_runner_on_unreachable"])
def test_skipped_and_unreachable_results_are_not_rebuilt(callback, hook):
    getattr(callback, hook)(make_result(IOS, ios_task(), {"changed": False}))
    assert records()[0]["args_available"] is False


def test_actions_without_an_adapter_are_not_rebuilt(callback):
    callback.v2_runner_on_ok(make_result("ansible.builtin.shell", {"_raw_params": "reload"}))
    record = records()[0]
    assert record["args_available"] is False
    assert record["arg_keys"] == []


def test_values_json_cannot_carry_make_the_arguments_unavailable(callback):
    callback.v2_runner_on_ok(make_result(IOS, {**ios_task(), "state": {"merged"}}))
    assert records()[0]["args_available"] is False


def test_each_loop_item_records_its_own_arguments(callback):
    for index, peer in enumerate(("10.0.0.2", "10.0.0.3")):
        args = {"config": {"as_number": "65001", "neighbors": [
            {"neighbor_address": peer, "remote_as": "65002"}]}}
        callback.v2_runner_item_on_ok(make_result(
            IOS, args, {"changed": True, "ansible_loop": {"index0": index}}, loop=["a", "b"]))
    first, second = records()
    assert first["fields"]["neighbors"][0]["neighbor_address"] == "10.0.0.2"
    assert second["fields"]["neighbors"][0]["neighbor_address"] == "10.0.0.3"
    assert (first["loop_index"], second["loop_index"]) == (0, 1)
