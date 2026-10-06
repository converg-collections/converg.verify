"""Arguments rebuilt from the task when ansible-core returns no `invocation`.

ansible-core 2.21 omits `invocation` unless asked, and netcommon's in-worker module
execution never returns it there. converg then rebuilds an adapter action's arguments
from the task through the vendor's argument spec and the module's own no_log masking.
"""

from __future__ import annotations

import json
import sys
import types
from datetime import date
from types import SimpleNamespace

import ansible.release
import pytest
from ansible.parsing.yaml.loader import AnsibleLoader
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
    callback.v2_runner_on_ok(make_result(action, args, module_result))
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


def _coverage(record):
    task = planning.captured_task(record)
    platform = adapters.for_action(task.action).platform
    result = classify.classify(task, {task.host: platform})
    return result, classify.coverage_for(task, result)


@pytest.mark.parametrize("invocation", [False, True])
def test_coverage_written_leaves_only(callback, invocation):
    raw = ios_task()
    raw["config"]["bgp"] = {"log_neighbor_changes": True}
    adapter = adapters.for_action(IOS)
    validated = adapting.task_module_arguments(adapter, raw)
    payload = {"invocation": {"module_args": validated}} if invocation else None
    callback.v2_runner_on_ok(make_result(IOS, raw, payload))
    record = records()[0]
    result, cov = _coverage(record)
    assert result.klass == classify.SUPPORTED_CONFIG
    assert record["fields"]["state"] == "merged"
    paths = {item["path"] for item in cov}
    assert "state" not in paths
    assert "config.bgp.default.ipv4_unicast" not in paths
    assert "config.bgp.default.route_target.filter" not in paths
    assert "config.bgp.log_neighbor_changes" in paths
    assert set(record["fields"]["shape"]) == {
        "config.as_number", "config.neighbors[].neighbor_address",
        "config.neighbors[].remote_as", "config.bgp.log_neighbor_changes"}


@pytest.mark.parametrize("value", [False, True])
def test_coverage_keeps_written_default(callback, value):
    raw = ios_task()
    raw["state"] = "merged"
    raw["config"]["bgp"] = {"default": {"ipv4_unicast": value}}
    callback.v2_runner_on_ok(make_result(IOS, raw))
    _, cov = _coverage(records()[0])
    assert {item["path"]: item["disposition"] for item in cov} == {
        None: "verified", "state": "verified", "config.as_number": "verified",
        "config.neighbors[0].neighbor_address": "verified",
        "config.neighbors[0].remote_as": "verified",
        "config.bgp.default.ipv4_unicast": "unclaimed"}


@pytest.mark.parametrize("invocation", [False, True])
def test_alias_canonical_written(callback, invocation):
    raw = {"config": {"as_number": "64512", "neighbors": [
        {"peer": "10.255.93.3", "remote_as": "65093"},
        {"peer": "10.255.93.4", "remote_as": "65094", "shutdown": False}]}}
    adapter = adapters.for_action(EOS)
    validated = adapting.task_module_arguments(adapter, raw)
    payload = {"invocation": {"module_args": validated}} if invocation else None
    callback.v2_runner_on_ok(make_result(EOS, raw, payload))
    result, cov = _coverage(records()[0])
    assert result.klass == classify.SUPPORTED_CONFIG
    assert {item["path"] for item in cov} == {
        None, "config.as_number", "config.neighbor[0].neighbor_address",
        "config.neighbor[0].remote_as", "config.neighbor[1].neighbor_address",
        "config.neighbor[1].remote_as", "config.neighbor[1].shutdown"}
    assert all(item["disposition"] == "verified" for item in cov)


@pytest.mark.parametrize("invocation", [False, True])
def test_alias_conflict_refused(callback, invocation):
    raw = ios_task()
    raw["config"]["neighbor"] = [{"neighbor_address": "10.0.0.3", "remote_as": "65003"}]
    adapter = adapters.for_action(IOS)
    validated = adapting.task_module_arguments(adapter, raw)
    assert validated["config"]["neighbors"][0]["neighbor_address"] == "10.0.0.3"
    payload = {"invocation": {"module_args": validated}} if invocation else None
    callback.v2_runner_on_ok(make_result(IOS, raw, payload))
    record = records()[0]
    assert record["fields"]["alias_conflicts"] == ["config.neighbor", "config.neighbors"]
    result, cov = _coverage(record)
    assert result.klass == classify.UNSUPPORTED
    assert result.availability_reason == "no_admission_for_leaf"
    for path in ("config.neighbor", "config.neighbors"):
        assert path in result.reason
        assert any(item["path"] == path and item["disposition"] == "unclaimed" for item in cov)
    assert "different values" in result.reason
    assert planning.build_plan([record], {"device-01": {"ansible_network_os": adapter.platform}}).obligations == []


@pytest.mark.parametrize("raw,reason", [
    (None, "non_mapping"), ("{{ args }}", "non_mapping"),
    (ios_task(description="{{ description }}"), "template"),
    (ios_task(description="{% if x %}y{% endif %}"), "template"),
    (ios_task(description="{# hidden #}"), "template"),
])
def test_written_and_alias_checks_skipped_are_visible_in_coverage(callback, raw, reason):
    from ansible_collections.converg.verify.plugins.plugin_utils import coverage

    adapter = adapters.for_action(IOS)
    validated = adapting.task_module_arguments(adapter, ios_task())
    callback.v2_runner_on_ok(make_result(IOS, raw, {"invocation": {"module_args": validated}}))
    record = records()[0]
    assert record["fields"]["written_check"] == "skipped"
    assert record["fields"]["alias_check"] == "skipped"
    assert record["fields"]["checks_skip_reason"] == reason
    assert record["fields"]["leaf_paths"] == list(adapter.extract(validated)["leaf_paths"])
    result, cov = _coverage(record)
    assert result.klass == classify.SUPPORTED_CONFIG
    assert any(item["path"] is None and item["disposition"] == "unclaimed"
               and item["reason"] == f"written_leaf_and_alias_checks_skipped_{reason}" for item in cov)
    coverage.validate(cov)
    assert adapting.written_paths(adapter, raw) is None
    assert adapting.alias_conflicts(adapter, raw) == ()


def test_equal_alias_values_are_admitted_and_conflict_values_are_not_stored(callback):
    raw = ios_task()
    raw["config"]["neighbor"] = json.loads(json.dumps(raw["config"]["neighbors"]))
    callback.v2_runner_on_ok(make_result(IOS, raw))
    assert _coverage(records()[0])[0].klass == classify.SUPPORTED_CONFIG
    raw["config"]["neighbors"][0]["description"] = SECRET
    raw["config"]["neighbor"][0]["description"] = "different"
    callback.v2_runner_on_ok(make_result(IOS, raw))
    assert _coverage(records()[1])[0].klass == classify.UNSUPPORTED
    assert SECRET not in spool_text()


def test_nested_alias_conflict_keeps_index_and_raw_spelling(callback):
    raw = {"config": {"as_number": "64512", "neighbors": [
        {"peer": "10.0.0.2", "neighbor_address": "10.0.0.3", "remote_as": "65002"}]}}
    adapter = adapters.for_action(EOS)
    assert adapting.alias_conflicts(adapter, raw) == (
        "config.neighbors[0].neighbor_address", "config.neighbors[0].peer")
    callback.v2_runner_on_ok(make_result(EOS, raw))
    assert _coverage(records()[0])[0].klass == classify.UNSUPPORTED


def test_written_indices_do_not_keep_defaults_on_other_entries(callback):
    raw = {"config": {"as_number": "64512", "neighbors": [
        {"peer": "10.0.0.2", "remote_as": "65002", "shutdown": False},
        {"peer": "10.0.0.3", "remote_as": "65003"}]}}
    adapter = adapters.for_action(EOS)
    validated = adapting.task_module_arguments(adapter, raw)
    validated["config"]["neighbor"][1]["shutdown"] = False
    fields = adapter.extract(validated, written=adapting.written_paths(adapter, raw))
    assert "config.neighbor[0].shutdown" in fields["leaf_paths"]
    assert "config.neighbor[1].shutdown" not in fields["leaf_paths"]
    assert "config.neighbor[].shutdown" in fields["shape"]


def test_explicit_none_and_empty_containers_add_no_written_leaf(callback):
    from collections import UserDict

    adapter = adapters.for_action(IOS)
    assert adapting.written_paths(adapter, UserDict({"state": None, "config": {}})) == set()
    assert adapter.extract(adapting.task_module_arguments(adapter, ios_task()), written=set())["shape"] == ()


@pytest.mark.parametrize("raw,reason", [
    (None, "non_mapping"),
    ({**ios_task(), "state": "{{ desired_state }}"}, "template"),
])
def test_skipped_checks_are_named_when_arguments_cannot_be_rebuilt(callback, raw, reason):
    callback.v2_runner_on_ok(make_result(IOS, raw))
    record = records()[0]
    assert record["args_available"] is False
    assert record["fields"]["alias_check"] == "skipped"
    assert record["fields"]["written_check"] == "skipped"
    result, cov = _coverage(record)
    assert result.availability_reason == "arguments_withheld"
    assert sum(item["path"] is None and item["disposition"] == "unclaimed" for item in cov) == 1
    assert any(item["reason"] == f"written_leaf_and_alias_checks_skipped_{reason}" for item in cov)



def test_skipped_checks_do_not_replace_automation_failure_coverage(callback):
    adapter = adapters.for_action(IOS)
    args = adapting.task_module_arguments(adapter, ios_task())
    callback.v2_runner_on_failed(make_result(IOS, None, {"invocation": {"module_args": args}}))
    result, cov = _coverage(records()[0])
    assert result.klass == classify.AUTOMATION_FAILED
    assert cov[0]["disposition"] == "blocking"
    assert all(item["disposition"] == "blocking" for item in cov if item["path"] is not None)
    assert sum(item["disposition"] == "unclaimed" for item in cov) == 1


@pytest.fixture(params=[False, True], ids=["date-in-alias", "date-in-canonical"])
def dated_alias_arguments(request):
    loader = AnsibleLoader("description: 2026-10-06\n")
    try:
        description = loader.get_single_data()["description"]
    finally:
        loader.dispose()
    assert isinstance(description, date)
    raw = ios_task(description=str(description))
    raw["config"]["neighbor"] = [dict(raw["config"]["neighbors"][0])]
    dated_key = "neighbors" if request.param else "neighbor"
    raw["config"][dated_key][0]["description"] = description
    return raw, dated_key


@pytest.mark.parametrize("equal", [True, False], ids=["equal", "unequal"])
def test_alias_conflicts_accept_loader_dates(dated_alias_arguments, equal):
    import vendor_shapes  # noqa: F401

    _vendors_installed()
    raw, dated_key = dated_alias_arguments
    if not equal:
        other_key = "neighbor" if dated_key == "neighbors" else "neighbors"
        raw["config"][other_key][0]["description"] = "2026-10-07"
    expected = () if equal else ("config.neighbor", "config.neighbors")
    assert adapting.alias_conflicts(adapters.for_action(IOS), raw) == expected


@pytest.mark.parametrize("equal", [True, False], ids=["equal", "unequal"])
def test_alias_loader_dates_do_not_fail_capture(callback, dated_alias_arguments, equal):
    raw, dated_key = dated_alias_arguments
    if not equal:
        other_key = "neighbor" if dated_key == "neighbors" else "neighbors"
        raw["config"][other_key][0]["description"] = "2026-10-07"
    # Invocation carries validated strings while the task retains its loaded date.
    validated = adapting.task_module_arguments(
        adapters.for_action(IOS), json.loads(json.dumps(raw, default=str)))
    assert validated is not None
    callback.v2_runner_on_ok(make_result(IOS, raw, {"invocation": {"module_args": validated}}))
    assert callback.capture_failed is False
    assert spool.capture_failure_reason(spool.require_run()) is None
    captured = records()
    assert len(captured) == 1
    record = captured[0]
    assert record["args_available"] is True
    assert record["fields"]["alias_conflicts"] == (
        [] if equal else ["config.neighbor", "config.neighbors"])
    result, cov = _coverage(record)
    assert result.klass == (classify.SUPPORTED_CONFIG if equal else classify.UNSUPPORTED)
    if not equal:
        assert all(any(item["path"] == path and item["disposition"] == "unclaimed"
                       for item in cov) for path in ("config.neighbor", "config.neighbors"))


def test_alias_comparison_normalizes_mapping_containers(monkeypatch):
    from collections import UserDict

    monkeypatch.setattr(adapting, "alias_map", lambda *args: {"alias": "canonical"})
    adapter = SimpleNamespace(argspec_module="unused", argspec_class="unused")
    raw = {"alias": UserDict({"description": date(2026, 10, 6), "nested": (1, 2)}),
           "canonical": {"nested": [1, 2], "description": "2026-10-06"}}
    assert adapting.alias_conflicts(adapter, raw) == ()
    raw["canonical"]["description"] = "2026-10-07"
    assert adapting.alias_conflicts(adapter, raw) == ("alias", "canonical")
