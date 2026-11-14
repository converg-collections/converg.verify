from __future__ import annotations

import os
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
    loop=None,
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
        loop=loop,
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
    spool.clear_capture_skipped()


def test_playbook_start_opens_a_run(callback):
    assert spool.current_run() is not None
    assert callback.capture_failed is False


def test_multiple_playbooks_in_one_invocation_keep_one_run(callback):
    first = spool.current_run()

    callback.v2_playbook_on_start(SimpleNamespace(_file_name="verify.yml"))

    assert spool.current_run() is first
    assert len([path for path in first.path.parent.iterdir() if path.is_dir()]) == 1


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


def test_censored_payload_with_invocation_never_exposes_arguments(callback):
    secret = "must-not-be-recorded"
    callback.v2_runner_on_ok(
        make_result(
            "cisco.ios.ios_bgp_global",
            "ios-01",
            {"config": {"password": secret}},
            payload_updates={"censored": "output hidden"},
        )
    )

    record = spool.read_tasks(spool.require_run())[0]
    assert record["args_available"] is False
    assert record["arg_keys"] == []
    assert record["fields"] == {}
    assert secret not in str(record)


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


def test_non_loop_module_results_list_is_recorded(callback):
    callback.v2_runner_on_ok(
        make_result(
            "ansible.builtin.dnf",
            "localhost",
            {"name": "example"},
            payload_updates={"results": ["installed example"]},
        )
    )

    records = spool.read_tasks(spool.require_run())
    assert len(records) == 1
    assert records[0]["action"] == "ansible.builtin.dnf"


def test_loop_parent_result_is_not_recorded(callback):
    callback.v2_runner_on_ok(
        make_result(
            "ansible.builtin.debug",
            "localhost",
            {},
            loop=["one", "two"],
            payload_updates={"results": [{}, {}]},
        )
    )

    assert spool.read_tasks(spool.require_run()) == []


def test_unknown_loop_item_indexes_are_recorded_as_unknown(callback):
    callback.v2_runner_on_ok(make_result("ansible.builtin.debug", "localhost", {}))
    for item in ("one", "two"):
        callback.v2_runner_item_on_ok(
            make_result(
                "ansible.builtin.debug",
                "localhost",
                {},
                loop=["one", "two"],
                payload_updates={"item": item},
            )
        )

    records = spool.read_tasks(spool.require_run())
    assert [record["sequence"] for record in records] == [1, 2, 3]
    assert [record["loop_index"] for record in records] == [None, None, None]


@pytest.mark.parametrize(
    ("payload", "expected"),
    [
        ({"ansible_loop": {"index0": 4}}, 4),
        ({"ansible_index_var": "position", "position": 7}, 7),
    ],
)
def test_explicit_loop_item_indexes_are_preserved(callback, payload, expected):
    callback.v2_runner_item_on_ok(
        make_result(
            "ansible.builtin.debug",
            "localhost",
            {},
            loop=["item"],
            payload_updates=payload,
        )
    )

    assert spool.read_tasks(spool.require_run())[0]["loop_index"] == expected


def test_a_callback_failure_never_raises_into_ansible(callback, monkeypatch):
    def explode(*args, **kwargs):
        raise RuntimeError("disk gone")

    monkeypatch.setattr(spool, "append_task", explode)

    callback.v2_runner_on_ok(make_result("ansible.builtin.debug", "ios-01", {}))

    assert callback.capture_failed is True
    assert "disk gone" in callback.capture_error


def test_a_failed_middle_append_leaves_a_gap_and_blocks_sealing(callback, monkeypatch):
    real_append = spool.append_task
    calls = 0

    def fail_middle(run, record):
        nonlocal calls
        calls += 1
        if calls == 2:
            raise OSError("No space left on device")
        real_append(run, record)

    monkeypatch.setattr(spool, "append_task", fail_middle)

    callback.v2_runner_on_ok(make_result("ansible.builtin.debug", "ios-01", {}))
    callback.v2_runner_on_ok(make_result("cisco.ios.ios_bgp_global", "ios-01", {}))
    callback.v2_runner_on_ok(make_result("ansible.builtin.debug", "ios-01", {}))

    run = spool.current_run()
    assert run is not None
    assert [record["sequence"] for record in spool.read_tasks(run)] == [1, 3]
    marker = spool.read_document(run, spool.CAPTURE_FAILURE_DOCUMENT)
    assert "No space left on device" in marker["reason"]
    assert "No space left on device" in os.environ[spool.ENV_CAPTURE_FAILED]
    with pytest.raises(spool.SpoolError, match="capture failed"):
        spool.seal_run(run)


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
    with pytest.raises(spool.SpoolError, match="cannot open capture directory") as error:
        spool.require_run()
    assert "Fix the capture error and rerun" in str(error.value)


def test_stats_reports_captured_tasks_without_a_verdict(callback, monkeypatch):
    errors = []
    monkeypatch.setattr(callback._display, "error", errors.append)
    callback.v2_runner_on_ok(make_result("ansible.builtin.debug", "ios-01", {}))

    callback.v2_playbook_on_stats(None)
    callback.v2_playbook_on_stats(None)

    run = spool.require_run()
    marker = spool.read_document(run, "missing_verdict")
    assert marker["run_id"] == run.token
    assert marker["schema_version"] == spool.SCHEMA_VERSION
    assert marker["task_count"] == 1
    assert errors == [marker["reason"]]
    assert "NOT verified" in errors[0]
    assert "tag filter" in errors[0]
    assert "host limit" in errors[0]
    assert "ended early" in errors[0]
    assert "rerun the playbook" in errors[0]
    assert (run.path / "missing_verdict.json").stat().st_mode & 0o777 == 0o600
    assert callback.capture_failed is False


@pytest.mark.parametrize("status", ["PASS", "FAIL"])
def test_stats_does_not_report_a_stored_verdict(callback, monkeypatch, status):
    errors = []
    monkeypatch.setattr(callback._display, "error", errors.append)
    callback.v2_runner_on_ok(make_result("ansible.builtin.debug", "ios-01", {}))
    run = spool.require_run()
    spool.write_document(run, "verdict", {"status": status})

    callback.v2_playbook_on_stats(None)

    assert errors == []
    assert not (run.path / "missing_verdict.json").exists()


@pytest.mark.parametrize("open_run", [True, False])
def test_stats_does_not_report_an_empty_or_absent_run(callback, monkeypatch, open_run):
    errors = []
    monkeypatch.setattr(callback._display, "error", errors.append)
    run = spool.require_run()
    if not open_run:
        spool.close_run()

    callback.v2_playbook_on_stats(None)

    assert errors == []
    assert not (run.path / "missing_verdict.json").exists()


@pytest.mark.parametrize("failure", ["write", "display", "notice"])
def test_stats_failure_never_raises_into_ansible(callback, monkeypatch, failure):
    callback.v2_runner_on_ok(make_result("ansible.builtin.debug", "ios-01", {}))

    def explode(*args, **kwargs):
        raise OSError("report unavailable")

    if failure == "write":
        monkeypatch.setattr(spool, "write_document", explode)
    elif failure == "display":
        monkeypatch.setattr(callback._display, "error", explode)
    else:
        spool.close_run()
        callback._skip("prepare.yml", ["converge.yml"])
        monkeypatch.setattr(callback._display, "display", explode)

    callback.v2_playbook_on_stats(None)

    assert callback.capture_failed is True
    assert "report unavailable" in callback.capture_error


@pytest.mark.parametrize("has_verdict", [True, False])
def test_two_files_report_missing_verdict_only_after_last_file(callback, monkeypatch, has_verdict):
    monkeypatch.setattr(capture_module.context, "CLIARGS", {"args": ("change.yml", "verify.yml")})
    errors = []
    monkeypatch.setattr(callback._display, "error", errors.append)
    callback.v2_runner_on_ok(make_result("ansible.builtin.debug", "localhost", {"msg": "first"}))
    run = spool.require_run()
    callback.v2_playbook_on_stats(None)
    assert errors == []
    assert not (run.path / "missing_verdict.json").exists()
    callback.v2_playbook_on_start(SimpleNamespace(_file_name="verify.yml"))
    callback.v2_runner_on_ok(make_result("ansible.builtin.debug", "localhost", {"msg": "second"}))
    if has_verdict:
        spool.write_document(run, "verdict", {"status": "PASS"})
    callback.v2_playbook_on_stats(None)
    if has_verdict:
        assert errors == []
        assert not (run.path / "missing_verdict.json").exists()
    else:
        assert len(errors) == 1
        assert "never reached a verdict" in errors[0]
        assert spool.read_document(run, "missing_verdict")["task_count"] == 2


@pytest.mark.parametrize("action", ["ansible.builtin.uri", "ansible.builtin.shell"])
@pytest.mark.parametrize("delegate", ["localhost", "eos-01"])
def test_delegated_unknown_mutation_stays_in_the_plan(callback, action, delegate):
    from ansible_collections.converg.verify.plugins.plugin_utils import classify, planning

    callback.v2_runner_on_ok(make_result(action, "ios-01", {}, delegate_to=delegate))
    records = spool.read_tasks(spool.require_run())
    assert records[0]["inventory_host"] == "ios-01"
    assert records[0]["delegated_to"] == delegate
    task = planning.captured_task(records[0])
    hosts = {"ios-01": {"ansible_network_os": "ios"},
             "eos-01": {"ansible_network_os": "eos"}}
    classified = classify.classify(task, planning.network_hosts(hosts))
    assert classified.klass == classify.UNSUPPORTED
    plan = planning.build_plan(records, hosts)
    assert plan.problems[0][0] == "NO_VERIFIABLE_INTENT"
    assert plan.coverage == [{"sequence": records[0]["sequence"], "device": delegate, "action": action,
                              "path": None, "disposition": "unclaimed",
                              "reason": "no_adapter_for_action"}]


def test_start_is_before_execution_not_receipt(callback, monkeypatch):
    result = make_result("cisco.ios.ios_bgp_global", "ios-01", {})
    ticks = iter([0.0, 20.0])
    monkeypatch.setattr(capture_module.time, "monotonic", lambda: next(ticks))
    callback.v2_playbook_on_task_start(result.task, False)
    callback.v2_runner_on_ok(result)
    record = spool.read_tasks(spool.require_run())[0]
    assert record["start_status"] == "paired"
    assert record["started_monotonic"] == 0.0
    assert record["ended_monotonic"] == 20.0
    assert record["started_at"].endswith("Z")
    assert record["ended_at"] == record["timestamp"]
    assert 15 < 30 - record["started_monotonic"]


def test_missing_start_is_explicit(callback):
    callback.v2_runner_on_ok(make_result("ansible.builtin.debug", "ios-01", {}))
    record = spool.read_tasks(spool.require_run())[0]
    assert record["start_status"] == "missing"
    assert record["started_at"] is None
    assert record["started_monotonic"] is None
    assert record["ended_monotonic"] is not None


def test_loop_items_share_the_earliest_task_start(callback, monkeypatch):
    result = make_result("ansible.builtin.debug", "ios-01", {}, loop=[1, 2])
    ticks = iter([0.0, 10.0, 12.0, 20.0])
    monkeypatch.setattr(capture_module.time, "monotonic", lambda: next(ticks))
    callback.v2_playbook_on_task_start(result.task, False)
    callback.v2_runner_item_on_ok(result)
    callback.v2_playbook_on_task_start(result.task, False)
    callback.v2_runner_item_on_ok(result)
    records = spool.read_tasks(spool.require_run())
    assert [r["started_monotonic"] for r in records] == [0.0, 0.0]
    assert [r["ended_monotonic"] for r in records] == [10.0, 20.0]


def test_later_start_cannot_be_paired_to_an_earlier_result(callback, monkeypatch):
    result = make_result("ansible.builtin.debug", "ios-01", {}, loop=[1])
    ticks = iter([20.0, 10.0])
    monkeypatch.setattr(capture_module.time, "monotonic", lambda: next(ticks))
    callback.v2_playbook_on_task_start(result.task, False)
    callback.v2_runner_item_on_ok(result)
    record = spool.read_tasks(spool.require_run())[0]
    assert record["start_status"] == "invalid_order"
    assert record["started_monotonic"] is None
    assert record["started_at"] is None


def test_start_is_matched_by_uuid(callback):
    first = make_result("ansible.builtin.debug", "ios-01", {})
    callback.v2_playbook_on_task_start(first.task, False)
    other = make_result("ansible.builtin.debug", "ios-01", {})
    other.task._uuid = "another-task"
    callback.v2_runner_on_ok(other)
    assert spool.read_tasks(spool.require_run())[0]["start_status"] == "missing"


def test_start_hook_failure_is_sticky(callback, monkeypatch):
    def broken():
        raise RuntimeError("clock unavailable")
    monkeypatch.setattr(capture_module.time, "monotonic", broken)
    callback.v2_playbook_on_task_start(make_result("debug", "ios-01", {}).task, False)
    assert callback.capture_failed
    assert "clock unavailable" in callback.capture_error


SCOPE_SETTING = "CONVERG_CAPTURE_PLAYBOOKS"


@pytest.fixture()
def scoped(tmp_path, monkeypatch):
    """A fresh callback per scope value. The spool base is empty until a run opens."""
    base = tmp_path / "spool"
    monkeypatch.setenv(spool.ENV_BASE_DIR, str(base))
    monkeypatch.setattr(capture_module.context, "CLIARGS", {"args": ("one.yml",)})
    spool.close_run()

    def make(value):
        monkeypatch.setenv(SCOPE_SETTING, value)
        return capture_module.CallbackModule()

    make.base = base
    yield make
    spool.close_run()
    spool.clear_capture_skipped()


def run_document():
    return spool.read_anchored(spool.require_run(), spool.RUN_DOCUMENT)


def test_no_scope_opens_at_the_first_playbook(scoped, monkeypatch):
    monkeypatch.delenv(SCOPE_SETTING, raising=False)
    callback = capture_module.CallbackModule()
    callback.v2_playbook_on_start(SimpleNamespace(_file_name="prepare.yml"))
    assert run_document()["capture_scope"] is None
    assert spool.ENV_CAPTURE_SKIPPED not in os.environ


def test_scope_opens_at_the_named_playbook(scoped):
    callback = scoped("converge.yml")
    callback.v2_playbook_on_start(SimpleNamespace(_file_name="/abs/dir/converge.yml"))
    assert run_document()["capture_scope"] == {
        "playbooks": ["converge.yml"], "opened_by": "converge.yml", "skipped_before_open": []}
    assert spool.ENV_CAPTURE_SKIPPED not in os.environ


@pytest.mark.parametrize(("scope", "file_name"), [
    ("converge.yml", "/abs/dir/converge.yaml"),
    ("converge.yml", "/abs/dir/Converge.yml"),
    ("*.yml", "/abs/dir/converge.yml"),
    ("./other/converge.yml", "converge.yml"),
], ids=["converge.yaml", "Converge.yml", "glob", "path-elsewhere"])
def test_scope_skip_never_opens_a_run(scoped, tmp_path, monkeypatch, scope, file_name):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "converge.yml").write_text("")
    (tmp_path / "other").mkdir()
    (tmp_path / "other" / "converge.yml").write_text("")
    callback = scoped(scope)
    callback.v2_playbook_on_start(SimpleNamespace(_file_name=file_name))
    assert spool.current_run() is None
    assert not scoped.base.exists()
    assert callback.capture_failed is False
    skipped = os.environ[spool.ENV_CAPTURE_SKIPPED]
    assert os.path.basename(file_name) in skipped
    assert f"{SCOPE_SETTING}={scope}" in skipped


def test_a_path_entry_matches_only_the_same_file(scoped, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    for directory in ("x", "y"):
        (tmp_path / directory).mkdir()
        (tmp_path / directory / "converge.yml").write_text("")
    callback = scoped("./x/converge.yml")
    callback.v2_playbook_on_start(SimpleNamespace(_file_name=str(tmp_path / "y" / "converge.yml")))
    assert spool.current_run() is None
    callback = scoped("./x/converge.yml")
    callback.v2_playbook_on_start(SimpleNamespace(_file_name=str(tmp_path / "x" / "converge.yml")))
    assert run_document()["capture_scope"]["playbooks"] == ["./x/converge.yml"]


@pytest.mark.parametrize("value", ["", " , ", ",,"])
def test_an_empty_scope_means_no_scope(scoped, value):
    callback = scoped(value)
    callback.v2_playbook_on_start(SimpleNamespace(_file_name="prepare.yml"))
    assert run_document()["capture_scope"] is None


def test_scope_naming_the_second_file_records_the_first(scoped, monkeypatch):
    monkeypatch.setattr(capture_module.context, "CLIARGS", {"args": ("first.yml", "second.yml")})
    callback = scoped("second.yml")
    callback.v2_playbook_on_start(SimpleNamespace(_file_name="first.yml"))
    callback.v2_runner_on_ok(make_result("ansible.builtin.debug", "localhost", {"msg": "first"}))
    assert spool.current_run() is None
    assert callback.capture_failed is False
    callback.v2_playbook_on_start(SimpleNamespace(_file_name="second.yml"))
    document = run_document()
    assert document["capture_scope"] == {
        "playbooks": ["second.yml"], "opened_by": "second.yml",
        "skipped_before_open": ["first.yml"]}
    assert spool.read_document(spool.require_run(), spool.RUN_DOCUMENT) == document


def test_scope_naming_the_first_file_captures_the_second(scoped, monkeypatch):
    monkeypatch.setattr(capture_module.context, "CLIARGS", {"args": ("first.yml", "second.yml")})
    callback = scoped("first.yml")
    callback.v2_playbook_on_start(SimpleNamespace(_file_name="first.yml"))
    run = spool.require_run()
    callback.v2_playbook_on_start(SimpleNamespace(_file_name="second.yml"))
    callback.v2_runner_on_ok(make_result("ansible.builtin.debug", "localhost", {"msg": "second"}))
    assert spool.current_run() is run
    assert run_document()["capture_scope"]["skipped_before_open"] == []
    assert [record["sequence"] for record in spool.read_tasks(run)] == [1]


def test_stats_prints_the_scope_notice_once(scoped, monkeypatch):
    callback = scoped("converge.yml")
    shown, errors = [], []
    monkeypatch.setattr(callback._display, "display", lambda message, *a, **k: shown.append((message, a, k)))
    monkeypatch.setattr(callback._display, "error", errors.append)
    callback.v2_playbook_on_start(SimpleNamespace(_file_name="/abs/prepare.yml"))
    callback.v2_runner_on_ok(make_result("ansible.builtin.debug", "localhost", {}))
    callback.v2_playbook_on_stats(None)
    callback.v2_playbook_on_stats(None)
    notice = ("converg: prepare.yml ran outside the capture scope "
              "(CONVERG_CAPTURE_PLAYBOOKS=converge.yml); its tasks were not verified.")
    assert shown == [(notice, (), {})]
    assert errors == []
    assert callback.capture_failed is False


class StubLoader:
    """Stand in for Ansible's module loader and remember what it was asked."""

    def __init__(self, *, resolved=True, fqcn=None, error=None):
        self.resolved = resolved
        self.fqcn = fqcn
        self.error = error
        self.calls = []

    def find_plugin_with_context(self, name, collection_list=None):
        self.calls.append((name, collection_list))
        if self.error is not None:
            raise self.error
        return SimpleNamespace(resolved=self.resolved, resolved_fqcn=self.fqcn)


def bgp_result(action, *, collections=None, resolved_action=None):
    result = make_result(action, "ios-01", {
        "config": {"as_number": "65001",
                   "neighbors": [{"neighbor_address": "10.100.0.2", "remote_as": "65002"}]},
        "state": "merged"})
    result.task.collections = collections
    result.task.resolved_action = resolved_action or action
    return result


def use_loader(monkeypatch, loader):
    monkeypatch.setattr(capture_module, "module_loader", loader, raising=False)
    return loader


@pytest.mark.parametrize("written", ["ios_bgp_global", "cisco.ios.bgp_global"])
def test_a_short_or_redirected_name_records_the_module_ansible_resolved(callback, monkeypatch, written):
    loader = use_loader(monkeypatch, StubLoader(fqcn="cisco.ios.ios_bgp_global"))
    collections = ["cisco.ios", "ansible.legacy"]

    callback.v2_runner_on_ok(bgp_result(written, collections=collections,
                                        resolved_action="cisco.ios.ios_bgp_global"))

    assert callback.capture_failed is False, callback.capture_error
    record = spool.read_tasks(spool.require_run())[0]
    assert record["action"] == "cisco.ios.ios_bgp_global"
    assert record["resolved_action"] == "cisco.ios.ios_bgp_global"
    assert record["fields"]["as_number"] == "65001"
    assert loader.calls == [(written, collections)]


def test_the_action_plugin_name_never_replaces_the_module_name(callback, monkeypatch):
    use_loader(monkeypatch, StubLoader(fqcn="community.okd.k8s"))

    callback.v2_runner_on_ok(bgp_result("community.okd.k8s", resolved_action="kubernetes.core.k8s_info"))

    record = spool.read_tasks(spool.require_run())[0]
    assert record["action"] == "community.okd.k8s"
    assert record["resolved_action"] == "kubernetes.core.k8s_info"


@pytest.mark.parametrize("loader", [
    pytest.param(StubLoader(resolved=False, fqcn="cisco.ios.ios_bgp_global"), id="unresolved"),
    pytest.param(StubLoader(error=RuntimeError("loader broke")), id="raises"),
    pytest.param(StubLoader(fqcn=42), id="not-a-string"),
    pytest.param(StubLoader(fqcn=None), id="none"),
    pytest.param(StubLoader(fqcn=""), id="empty"),
])
def test_the_written_name_is_kept_when_the_loader_gives_no_module(callback, monkeypatch, loader):
    use_loader(monkeypatch, loader)

    callback.v2_runner_on_ok(bgp_result("ios_bgp_global", collections=["cisco.ios"]))

    assert callback.capture_failed is False, callback.capture_error
    record = spool.read_tasks(spool.require_run())[0]
    assert record["action"] == "ios_bgp_global"
    assert record["fields"] == {}


def test_the_helper_never_raises(monkeypatch):
    use_loader(monkeypatch, StubLoader(error=ValueError("collection metadata was not loaded")))
    task = SimpleNamespace(action="ios_bgp_global", collections=["cisco.ios"])

    assert capture_module.recorded_action(task) == "ios_bgp_global"


@pytest.mark.parametrize("fqcn", ["ios_bgp_global", "ansible.legacy.ios_bgp_global"])
def test_a_local_module_with_a_supported_short_name_is_not_adapted(callback, monkeypatch, fqcn):
    from ansible_collections.converg.verify.plugins.plugin_utils import adapters, classify, planning

    use_loader(monkeypatch, StubLoader(fqcn=fqcn))

    callback.v2_runner_on_ok(bgp_result("ios_bgp_global", resolved_action="ios_bgp_global"))

    record = spool.read_tasks(spool.require_run())[0]
    assert record["action"] == "ansible.legacy.ios_bgp_global"
    assert adapters.for_action(record["action"]) is None
    assert record["fields"] == {}
    hosts = planning.network_hosts({"ios-01": {"ansible_network_os": "ios"}})
    classified = classify.classify(planning.captured_task(record), hosts)
    assert classified.klass == classify.UNSUPPORTED
    assert classified.availability_reason == "no_adapter_for_action"


def test_a_short_name_record_classifies_as_a_supported_change(callback, monkeypatch):
    from ansible_collections.converg.verify.plugins.plugin_utils import classify, planning
    from vendor_shapes import ios_args

    use_loader(monkeypatch, StubLoader(fqcn="cisco.ios.ios_bgp_global"))
    args = ios_args({"config": {"as_number": "65001", "neighbors": [
        {"neighbor_address": "10.100.0.2", "remote_as": "65002"}]}, "state": "merged"})
    result = make_result("ios_bgp_global", "ios-01", args)
    result.task.collections = ["cisco.ios", "ansible.legacy"]
    result.task.resolved_action = "cisco.ios.ios_bgp_global"

    callback.v2_runner_on_ok(result)

    record = spool.read_tasks(spool.require_run())[0]
    hosts = planning.network_hosts({"ios-01": {"ansible_network_os": "ios"}})
    classified = classify.classify(planning.captured_task(record), hosts)
    assert classified.klass == classify.SUPPORTED_CONFIG, classified
