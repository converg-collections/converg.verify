from __future__ import annotations

import json
import re
import stat

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import spool


@pytest.fixture(autouse=True)
def _reset():
    spool.close_run()
    spool.clear_capture_failure()
    spool.clear_capture_skipped()
    yield
    spool.close_run()
    spool.clear_capture_failure()
    spool.clear_capture_skipped()


def test_no_run_is_open_by_default():
    assert spool.current_run() is None


def test_open_run_creates_a_private_directory(tmp_path):
    run = spool.open_run(base_dir=tmp_path)
    assert run.token
    assert len(run.token) == 32
    assert run.path.is_dir()
    assert run.path.is_absolute()
    assert spool.current_run() is run
    assert stat.S_IMODE(tmp_path.stat().st_mode) == 0o700
    assert stat.S_IMODE(run.path.stat().st_mode) == 0o700
    assert stat.S_IMODE((run.path / spool.TASKS_FILE).stat().st_mode) == 0o600
    document = spool.read_document(run, spool.RUN_DOCUMENT)
    assert document == {
        "schema_version": "converg.v1",
        "run_id": run.token,
        "opened_at": document["opened_at"],
        "capture_scope": None,
    }


def test_append_and_read_preserve_order(tmp_path):
    run = spool.open_run(base_dir=tmp_path)
    spool.append_task(run, {"sequence": 1, "action": "a"})
    spool.append_task(run, {"sequence": 2, "action": "b"})
    assert [record["action"] for record in spool.read_tasks(run)] == ["a", "b"]


def test_append_is_one_json_object_per_line(tmp_path):
    run = spool.open_run(base_dir=tmp_path)
    spool.append_task(run, {"sequence": 1, "action": "a"})
    spool.append_task(run, {"sequence": 2, "action": "b"})
    lines = (run.path / "tasks.jsonl").read_text().strip().splitlines()
    assert len(lines) == 2
    assert json.loads(lines[1])["action"] == "b"


def test_a_truncated_trailing_line_is_rejected_not_ignored(tmp_path):
    run = spool.open_run(base_dir=tmp_path)
    spool.append_task(run, {"sequence": 1, "action": "a"})
    with (run.path / "tasks.jsonl").open("a") as handle:
        handle.write('{"sequence": 2, "acti')
    with pytest.raises(spool.SpoolError):
        spool.read_tasks(run)


def test_attach_run_requires_a_confined_matching_token(tmp_path):
    run = spool.open_run(base_dir=tmp_path)
    token = run.token
    spool.close_run()
    assert spool.current_run() is None
    reattached = spool.attach_run(base_dir=tmp_path, token=token)
    assert reattached.token == token

    sibling = tmp_path.parent / "sibling"
    sibling.mkdir()
    for invalid in ("", ".", "../sibling", str(sibling.resolve())):
        with pytest.raises(spool.SpoolError):
            spool.attach_run(base_dir=tmp_path, token=invalid)


def test_attach_run_error_does_not_disclose_the_token(tmp_path):
    token = "a" * 32
    with pytest.raises(spool.SpoolError) as caught:
        spool.attach_run(base_dir=tmp_path, token=token)
    assert token not in str(caught.value)


def test_documents_round_trip(tmp_path):
    run = spool.open_run(base_dir=tmp_path)
    spool.write_document(run, "plan", {"devices": ["ios-01"]})
    assert spool.read_document(run, "plan") == {"devices": ["ios-01"]}


def test_a_document_cannot_be_overwritten(tmp_path):
    run = spool.open_run(base_dir=tmp_path)
    spool.write_document(run, "plan", {"devices": ["ios-01"]})
    with pytest.raises(spool.SpoolError):
        spool.write_document(run, "plan", {"devices": ["eos-01"]})


def test_document_is_private(tmp_path):
    run = spool.open_run(base_dir=tmp_path)
    path = spool.write_document(run, "plan", {"devices": []})
    assert stat.S_IMODE(path.path.stat().st_mode) == 0o600


def test_open_run_uses_a_fresh_token(tmp_path):
    first = spool.open_run(base_dir=tmp_path)
    second = spool.open_run(base_dir=tmp_path)
    assert first.token != second.token


def test_open_run_refuses_to_reuse_a_run_directory(tmp_path, monkeypatch):
    token = "a" * 32
    monkeypatch.setattr(spool.secrets, "token_hex", lambda size: token)
    spool.open_run(base_dir=tmp_path)
    with pytest.raises(spool.SpoolError):
        spool.open_run(base_dir=tmp_path)


def test_require_run_fails_closed_without_an_open_run():
    with pytest.raises(spool.SpoolError, match="no converg capture is open"):
        spool.require_run()


@pytest.mark.parametrize("record", [None, "text", [1, 2], 12345])
def test_append_rejects_non_dictionary_records(tmp_path, record):
    run = spool.open_run(base_dir=tmp_path)
    with pytest.raises(spool.SpoolError, match="must be a dictionary"):
        spool.append_task(run, record)


@pytest.mark.parametrize("record", [None, "text", [1, 2], 12345])
def test_read_rejects_non_dictionary_records_with_line_number(tmp_path, record):
    run = spool.open_run(base_dir=tmp_path)
    (run.path / spool.TASKS_FILE).write_text(
        json.dumps(record) + "\n",
        encoding="utf-8",
    )
    with pytest.raises(spool.SpoolError, match="line 1"):
        spool.read_tasks(run)


def test_blank_task_lines_are_skipped(tmp_path):
    run = spool.open_run(base_dir=tmp_path)
    (run.path / spool.TASKS_FILE).write_text(
        '\n  \n{"sequence": 1, "action": "a"}\n\n',
        encoding="utf-8",
    )
    assert spool.read_tasks(run) == [{"sequence": 1, "action": "a"}]


def test_reader_splits_only_on_the_writer_line_delimiter(tmp_path):
    run = spool.open_run(base_dir=tmp_path)
    value = "vertical\x0bseparator\u2028separator"
    spool.append_task(run, {"sequence": 1, "value": value})
    assert spool.read_tasks(run)[0]["value"] == value


def test_newline_guard_rejects_a_multiline_serialization(tmp_path, monkeypatch):
    run = spool.open_run(base_dir=tmp_path)
    monkeypatch.setattr(spool.json, "dumps", lambda *args, **kwargs: "one\ntwo")
    with pytest.raises(spool.SpoolError, match="cannot contain a newline"):
        spool.append_task(run, {"sequence": 1})


def test_task_append_refuses_a_symlink(tmp_path):
    run = spool.open_run(base_dir=tmp_path)
    target = tmp_path / "attacker-target"
    target.write_text("unchanged", encoding="utf-8")
    tasks = run.path / spool.TASKS_FILE
    tasks.unlink()
    tasks.symlink_to(target)

    with pytest.raises(spool.SpoolError):
        spool.append_task(run, {"sequence": 1})
    assert target.read_text(encoding="utf-8") == "unchanged"


@pytest.mark.parametrize(
    "name",
    ["", "Plan", "two-words", "../../escaped", "a" * 65],
)
def test_document_names_are_restricted(tmp_path, name):
    run = spool.open_run(base_dir=tmp_path)
    with pytest.raises(spool.SpoolError, match="document name is invalid"):
        spool.write_document(run, name, {})
    with pytest.raises(spool.SpoolError, match="document name is invalid"):
        spool.read_document(run, name)


def test_non_finite_values_are_rejected_without_poisoning_document_slot(tmp_path):
    run = spool.open_run(base_dir=tmp_path)
    with pytest.raises(spool.SpoolError):
        spool.write_document(run, "plan", {"value": float("nan")})
    assert not (run.path / "plan.json").exists()
    spool.write_document(run, "plan", {"value": 1})
    assert spool.read_document(run, "plan") == {"value": 1}


def test_non_finite_task_values_are_rejected(tmp_path):
    run = spool.open_run(base_dir=tmp_path)
    with pytest.raises(spool.SpoolError):
        spool.append_task(run, {"sequence": 1, "value": float("inf")})
    (run.path / spool.TASKS_FILE).write_text(
        '{"sequence": 1, "value": NaN}\n',
        encoding="utf-8",
    )
    with pytest.raises(spool.SpoolError):
        spool.read_tasks(run)


def test_run_path_survives_a_working_directory_change(tmp_path, monkeypatch):
    base = tmp_path / "spool"
    run = spool.open_run(base_dir=base)
    spool.append_task(run, {"sequence": 1})
    monkeypatch.chdir(tmp_path)
    assert spool.read_tasks(run) == [{"sequence": 1}]


def test_run_repr_hides_the_full_token(tmp_path):
    run = spool.open_run(base_dir=tmp_path)
    assert run.token not in repr(run)
    assert str(run) == f"Run({run.token[:8]}...)"


def test_sealed_read_refuses_an_unsealed_run(tmp_path):
    run = spool.open_run(base_dir=tmp_path)
    spool.append_task(run, {"sequence": 1})
    with pytest.raises(spool.SpoolError):
        spool.read_tasks(run, require_sealed=True)


def test_seal_binds_record_count_and_task_digest(tmp_path):
    run = spool.open_run(base_dir=tmp_path)
    spool.append_task(run, {"sequence": 1, "action": "a"})
    spool.append_task(run, {"sequence": 2, "action": "b"})
    seal_path = spool.seal_run(run)

    assert stat.S_IMODE(seal_path.path.stat().st_mode) == 0o600
    assert spool.read_document(run, spool.SEAL_DOCUMENT)["record_count"] == 2
    assert spool.read_tasks(run, require_sealed=True) == [
        {"sequence": 1, "action": "a"},
        {"sequence": 2, "action": "b"},
    ]


def test_sealed_read_detects_a_changed_task_stream(tmp_path):
    run = spool.open_run(base_dir=tmp_path)
    spool.append_task(run, {"sequence": 1})
    spool.seal_run(run)
    spool.append_task(run, {"sequence": 2})
    with pytest.raises(spool.SpoolError, match="does not match"):
        spool.read_tasks(run, require_sealed=True)


def test_sealed_read_detects_a_changed_record_count(tmp_path):
    run = spool.open_run(base_dir=tmp_path)
    spool.append_task(run, {"sequence": 1})
    spool.seal_run(run)
    seal_path = run.path / "seal.json"
    seal = json.loads(seal_path.read_text(encoding="utf-8"))
    seal["record_count"] = 2
    seal_path.write_text(json.dumps(seal), encoding="utf-8")
    with pytest.raises(spool.SpoolError, match="does not match"):
        spool.read_tasks(run, require_sealed=True)


def test_seal_refuses_a_sequence_gap(tmp_path):
    run = spool.open_run(base_dir=tmp_path)
    spool.append_task(run, {"sequence": 2})
    with pytest.raises(spool.SpoolError, match="sequence"):
        spool.seal_run(run)


def test_an_empty_completed_run_can_be_sealed(tmp_path):
    run = spool.open_run(base_dir=tmp_path)
    spool.seal_run(run)
    assert spool.read_tasks(run, require_sealed=True) == []


def test_failure_marker_blocks_sealed_reads(tmp_path):
    run = spool.open_run(base_dir=tmp_path)
    spool.append_task(run, {"sequence": 1})
    spool.seal_run(run)
    spool.mark_capture_failed(run, "task append failed")

    with pytest.raises(spool.SpoolError, match="task append failed"):
        spool.read_tasks(run, require_sealed=True)


OPENED_AT = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}Z")


def test_open_run_records_when_it_opened_and_no_scope_by_default(tmp_path, monkeypatch):
    run = spool.open_run(base_dir=tmp_path)
    document = spool.read_anchored(run, spool.RUN_DOCUMENT)
    assert OPENED_AT.fullmatch(document["opened_at"])
    assert document["capture_scope"] is None
    # Whole seconds keep their microseconds, so every run sorts the same way.
    monkeypatch.setattr(spool, "datetime", type("Fixed", (), {
        "now": staticmethod(lambda zone: __import__("datetime").datetime(2026, 1, 2, 3, 4, 5, tzinfo=zone))}))
    assert spool.utc_timestamp() == "2026-01-02T03:04:05.000000Z"
    spool.close_run()
    given = spool.open_run(base_dir=tmp_path, opened_at="2026-10-15T17:22:50.174213Z",
                           scope={"playbooks": ["converge.yml"], "opened_by": "converge.yml",
                                  "skipped_before_open": ["prepare.yml"]})
    assert spool.read_anchored(given, spool.RUN_DOCUMENT) == {
        "schema_version": "converg.v1", "run_id": given.token,
        "opened_at": "2026-10-15T17:22:50.174213Z",
        "capture_scope": {"playbooks": ["converge.yml"], "opened_by": "converge.yml",
                          "skipped_before_open": ["prepare.yml"]}}


@pytest.mark.parametrize("scope", [
    [],
    {"playbooks": ["converge.yml"], "opened_by": "converge.yml"},
    {"playbooks": "converge.yml", "opened_by": "converge.yml", "skipped_before_open": []},
    {"playbooks": ["converge.yml"], "opened_by": None, "skipped_before_open": []},
    {"playbooks": ["converge.yml"], "opened_by": "converge.yml", "skipped_before_open": [1]},
    {"playbooks": ["converge.yml"], "opened_by": "converge.yml", "skipped_before_open": [],
     "extra": True},
])
def test_open_run_refuses_a_malformed_scope(tmp_path, scope):
    with pytest.raises(spool.SpoolError, match="capture scope"):
        spool.open_run(base_dir=tmp_path / "spool", scope=scope)
    assert not (tmp_path / "spool").exists()
    assert spool.current_run() is None


def test_require_run_names_the_playbook_the_scope_skipped(monkeypatch):
    monkeypatch.setenv(spool.ENV_CAPTURE_SKIPPED, "playbook converge.yaml was skipped by the "
                       "capture scope (CONVERG_CAPTURE_PLAYBOOKS=converge.yml)")
    with pytest.raises(spool.SpoolError) as error:
        spool.require_run()
    assert str(error.value) == (
        "no converg capture is open. This invocation's playbook converge.yaml was skipped by "
        "the capture scope (CONVERG_CAPTURE_PLAYBOOKS=converge.yml). Name the playbook that "
        "holds the change and the verification role, or clear the scope.")
