from __future__ import annotations

from types import SimpleNamespace

import pytest
from ansible_collections.converg.verify.plugins.callback import capture as capture_module
from ansible_collections.converg.verify.plugins.plugin_utils import spool


class FakeHost:
    def __init__(self, name: str) -> None:
        self.name = name

    def get_name(self) -> str:
        return self.name


def make_result(
    action: str,
    host: str,
    args: dict,
    *,
    changed: bool = True,
    check_mode: bool = False,
    delegate_to: str | None = None,
    no_log: bool = False,
    payload_updates: dict | None = None,
):
    payload = {"invocation": {"module_args": args}, "changed": changed}
    if no_log:
        payload = {
            "_ansible_no_log": True,
            "censored": "the output was hidden because no_log was set",
            "changed": changed,
        }
    if payload_updates:
        payload.update(payload_updates)
    task = SimpleNamespace(
        action=action,
        resolved_action=action,
        name="a task",
        _uuid="uuid-1",
        get_path=lambda: "playbook.yml:10",
        delegate_to=delegate_to,
        no_log=no_log,
        check_mode=check_mode,
    )
    return SimpleNamespace(
        host=FakeHost(host),
        task=task,
        result=payload,
        task_name="a task",
    )


@pytest.fixture()
def callback(tmp_path, monkeypatch):
    monkeypatch.setenv(spool.ENV_BASE_DIR, str(tmp_path))
    spool.close_run()
    instance = capture_module.CallbackModule()
    instance.v2_playbook_on_start(SimpleNamespace(_file_name="playbook.yml"))
    yield instance
    spool.close_run()


def test_playbook_start_opens_a_run(callback):
    assert spool.current_run() is not None
    assert callback.capture_failed is False


def test_a_supported_task_records_only_the_adapter_projection(callback):
    callback.v2_runner_on_ok(
        make_result(
            "cisco.ios.ios_bgp_global",
            "ios-01",
            {
                "config": {
                    "as_number": "65001",
                    "neighbors": [
                        {
                            "neighbor_address": "10.100.0.2",
                            "remote_as": "65002",
                            "password": "must-not-be-recorded",
                        }
                    ],
                },
                "state": "merged",
            },
        )
    )

    record = spool.read_tasks(spool.require_run())[0]
    assert record["action"] == "cisco.ios.ios_bgp_global"
    assert record["host"] == "ios-01"
    assert record["arg_keys"] == ["config", "state"]
    assert record["fields"]["as_number"] == "65001"
    assert "must-not-be-recorded" not in str(record)


def test_an_unsupported_task_records_keys_but_no_values(callback):
    callback.v2_runner_on_ok(
        make_result("ansible.builtin.shell", "ios-01", {"_raw_params": "reload"})
    )

    record = spool.read_tasks(spool.require_run())[0]
    assert record["action"] == "ansible.builtin.shell"
    assert record["arg_keys"] == ["_raw_params"]
    assert record["fields"] == {}


def test_a_real_no_log_shape_is_recorded_as_unavailable(callback):
    callback.v2_runner_on_ok(
        make_result("cisco.ios.ios_bgp_global", "ios-01", {}, no_log=True)
    )

    record = spool.read_tasks(spool.require_run())[0]
    assert record["args_available"] is False
    assert record["arg_keys"] == []
    assert record["fields"] == {}


def test_check_mode_comes_from_the_task_not_the_result_payload(callback):
    callback.v2_runner_on_ok(
        make_result(
            "ansible.builtin.file",
            "localhost",
            {"path": "/tmp/example", "state": "touch"},
            check_mode=True,
            payload_updates={"_ansible_check_mode": False},
        )
    )

    record = spool.read_tasks(spool.require_run())[0]
    assert record["check_mode"] is True


def test_delegation_uses_the_effective_host(callback):
    callback.v2_runner_on_ok(
        make_result(
            "ansible.builtin.debug",
            "ios-01",
            {"msg": "delegated"},
            delegate_to="controller-01",
        )
    )

    record = spool.read_tasks(spool.require_run())[0]
    assert record["host"] == "controller-01"
    assert record["delegated_to"] == "controller-01"


def test_a_failed_task_is_recorded_as_failed(callback):
    callback.v2_runner_on_failed(
        make_result("cisco.ios.ios_bgp_global", "ios-01", {})
    )

    record = spool.read_tasks(spool.require_run())[0]
    assert record["failed"] is True


def test_an_ignored_failure_is_still_recorded_as_failed(callback):
    callback.v2_runner_on_failed(
        make_result("cisco.ios.ios_bgp_global", "ios-01", {}),
        ignore_errors=True,
    )

    record = spool.read_tasks(spool.require_run())[0]
    assert record["failed"] is True
    assert record["ignored"] is True


def test_sequence_increases_with_execution_order(callback):
    callback.v2_runner_on_ok(make_result("ansible.builtin.debug", "ios-01", {}))
    callback.v2_runner_on_ok(make_result("ansible.builtin.debug", "eos-01", {}))

    records = spool.read_tasks(spool.require_run())
    assert [record["sequence"] for record in records] == [1, 2]


def test_a_callback_failure_never_raises_into_ansible(callback, monkeypatch):
    def explode(*args, **kwargs):
        raise RuntimeError("disk gone")

    monkeypatch.setattr(spool, "append_task", explode)

    callback.v2_runner_on_ok(make_result("ansible.builtin.debug", "ios-01", {}))

    assert callback.capture_failed is True
    assert "disk gone" in callback.capture_error


def test_an_open_failure_is_marked_as_a_callback_failure(tmp_path, monkeypatch):
    def explode(*args, **kwargs):
        raise spool.SpoolError("cannot open capture directory")

    spool.close_run()
    monkeypatch.setattr(spool, "open_run", explode)
    callback = capture_module.CallbackModule()

    callback.v2_playbook_on_start(SimpleNamespace(_file_name="playbook.yml"))

    assert callback.capture_failed is True
    assert "cannot open capture directory" in callback.capture_error
    assert spool.current_run() is None
