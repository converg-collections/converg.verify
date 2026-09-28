# SPDX-License-Identifier: GPL-3.0-or-later
"""The private, append-only run spool.

The callback opens a run in the controller process at playbook start. Ansible
forks its workers from that process, so an action plugin running later inherits
the module level run and finds the same directory. An action plugin that finds
no open run fails closed: it means the callback was never enabled, and converg
must never decide on a capture it does not have.

Task records are appended one JSON object per line. Appending only means a crash
cannot corrupt an earlier record, and the order on disk is the execution order.
Documents such as the observation plan are written once and never replaced.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ansible_collections.converg.verify.plugins.plugin_utils.records import SCHEMA_VERSION

ENV_BASE_DIR = "CONVERG_CAPTURE_DIR"
ENV_CAPTURE_FAILED = "CONVERG_CAPTURE_FAILED"
DEFAULT_BASE_DIR = ".converg"
TASKS_FILE = "tasks.jsonl"
RUN_DOCUMENT = "run"
SEAL_DOCUMENT = "seal"
CAPTURE_FAILURE_DOCUMENT = "capture_failure"
TOKEN_PATTERN = re.compile(r"[0-9a-f]{32}")
DOCUMENT_PATTERN = re.compile(r"[a-z][a-z0-9_]{0,63}")

_CURRENT: Run | None = None


class SpoolError(Exception):
    """The spool is missing, unreadable, or being used in an unsafe way."""


@dataclass(frozen=True)
class Run:
    token: str = field(repr=False)
    path: Path = field(repr=False)

    def __str__(self) -> str:
        return f"Run({self.token[:8]}...)"


def default_base_dir() -> Path:
    return Path(os.environ.get(ENV_BASE_DIR) or DEFAULT_BASE_DIR)


def open_run(base_dir: Path | str | None = None) -> Run:
    """Create a new run directory and make it the current run for this process."""
    global _CURRENT
    root = (Path(base_dir) if base_dir is not None else default_base_dir()).resolve()
    token = secrets.token_hex(16)
    path = root / token
    try:
        root.mkdir(mode=0o700, exist_ok=True)
        root.chmod(0o700)
        path.mkdir(mode=0o700, exist_ok=False)
        descriptor = os.open(
            path / TASKS_FILE,
            os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW,
            0o600,
        )
        os.close(descriptor)
    except OSError as error:
        raise SpoolError(f"cannot create a private run spool under {root}: {error}") from error
    run = Run(token=token, path=path)
    write_document(
        run,
        RUN_DOCUMENT,
        {"schema_version": SCHEMA_VERSION, "run_id": token},
    )
    _CURRENT = run
    return _CURRENT


def attach_run(base_dir: Path | str, token: str) -> Run:
    """Reattach to an existing run. Used only by tests and by replay."""
    global _CURRENT
    if TOKEN_PATTERN.fullmatch(token) is None:
        raise SpoolError("the requested run token is invalid")
    root = Path(base_dir).resolve()
    path = (root / token).resolve()
    if path.parent != root or not path.is_dir():
        raise SpoolError("no run spool exists for the requested token")
    _CURRENT = Run(token=token, path=path)
    return _CURRENT


def current_run() -> Run | None:
    return _CURRENT


def close_run() -> None:
    global _CURRENT
    _CURRENT = None


def clear_capture_failure() -> None:
    """Clear controller-local failure state before a new invocation starts."""
    os.environ.pop(ENV_CAPTURE_FAILED, None)


def mark_capture_failed(run: Run | None, reason: str) -> None:
    """Publish a sticky capture failure to workers and the current run."""
    message = str(reason).strip() or "the capture callback failed without a reason"
    os.environ[ENV_CAPTURE_FAILED] = message
    if run is None:
        return
    path = run.path / f"{CAPTURE_FAILURE_DOCUMENT}.json"
    if os.path.lexists(path):
        return
    write_document(
        run,
        CAPTURE_FAILURE_DOCUMENT,
        {
            "schema_version": SCHEMA_VERSION,
            "run_id": run.token,
            "reason": message,
        },
    )


def capture_failure_reason(run: Run | None = None) -> str | None:
    """Return the sticky capture failure visible to this process or run."""
    environment_reason = os.environ.get(ENV_CAPTURE_FAILED, "").strip()
    if environment_reason:
        return environment_reason
    if run is None:
        return None
    path = run.path / f"{CAPTURE_FAILURE_DOCUMENT}.json"
    if not os.path.lexists(path):
        return None
    marker = read_document(run, CAPTURE_FAILURE_DOCUMENT)
    if not isinstance(marker, dict):
        return "the capture failure marker is not a document"
    reason = marker.get("reason")
    if not isinstance(reason, str) or not reason.strip():
        return "the capture failure marker has no reason"
    return reason.strip()


def _raise_for_capture_failure(run: Run | None = None) -> None:
    reason = capture_failure_reason(run)
    if reason is None:
        return
    raise SpoolError(
        f"converg capture failed: {reason}. The captured task stream may be incomplete "
        "and cannot be verified. Fix the capture error and rerun the playbook."
    )


def require_run() -> Run:
    """Return the current run or fail closed with the reason a user can act on."""
    run = current_run()
    if run is None:
        _raise_for_capture_failure()
        raise SpoolError(
            "no converg capture is open. Enable the callback with "
            "callbacks_enabled = converg.verify.capture before the playbook runs."
        )
    _raise_for_capture_failure(run)
    return run


def canonical_bytes(value: Any) -> bytes:
    return json.dumps(
        value,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def append_task(run: Run, record: dict[str, Any]) -> None:
    if not isinstance(record, dict):
        raise SpoolError("a task record must be a dictionary")
    try:
        line = json.dumps(
            record,
            allow_nan=False,
            sort_keys=True,
            separators=(",", ":"),
        )
    except (TypeError, ValueError) as error:
        raise SpoolError(f"a task record is not valid JSON: {error}") from error
    if "\n" in line:
        raise SpoolError("a task record cannot contain a newline")
    path = run.path / TASKS_FILE
    try:
        descriptor = os.open(path, os.O_APPEND | os.O_WRONLY | os.O_NOFOLLOW)
        with os.fdopen(descriptor, "a", encoding="utf-8") as handle:
            handle.write(line + "\n")
    except OSError as error:
        raise SpoolError(f"cannot append to the capture file {path}: {error}") from error


def _read_bytes(path: Path) -> bytes:
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(descriptor, "rb") as handle:
            return handle.read()
    except OSError as error:
        raise SpoolError(f"cannot read {path}: {error}") from error


def _reject_json_constant(value: str) -> None:
    raise ValueError(f"{value} is not valid JSON")


def _parse_tasks(path: Path, contents: bytes) -> list[dict[str, Any]]:
    try:
        text = contents.decode("utf-8")
    except UnicodeDecodeError as error:
        raise SpoolError(f"the capture file {path} is not UTF-8: {error}") from error
    records: list[dict[str, Any]] = []
    for number, line in enumerate(text.split("\n"), start=1):
        if not line.strip():
            continue
        try:
            record = json.loads(line, parse_constant=_reject_json_constant)
        except ValueError as error:
            raise SpoolError(f"{path} line {number} is not readable: {error}") from error
        if not isinstance(record, dict):
            raise SpoolError(f"{path} line {number} is not a task record")
        records.append(record)
    return records


def _validate_sequence(path: Path, records: list[dict[str, Any]]) -> None:
    for expected, record in enumerate(records, start=1):
        sequence = record.get("sequence")
        if isinstance(sequence, bool) or sequence != expected:
            raise SpoolError(
                f"the capture file {path} has a missing or out-of-order sequence"
            )


def read_tasks(run: Run, *, require_sealed: bool = False) -> list[dict[str, Any]]:
    """Read every task record. A damaged line is an error, never a skipped record."""
    path = run.path / TASKS_FILE
    contents = _read_bytes(path)
    records = _parse_tasks(path, contents)
    if require_sealed:
        _raise_for_capture_failure(run)
        _validate_sequence(path, records)
        seal = read_document(run, SEAL_DOCUMENT)
        if not isinstance(seal, dict):
            raise SpoolError("the run seal is not a document")
        expected_digest = hashlib.sha256(contents).hexdigest()
        if (
            seal.get("schema_version") != SCHEMA_VERSION
            or seal.get("run_id") != run.token
            or seal.get("record_count") != len(records)
            or seal.get("tasks_sha256") != expected_digest
        ):
            raise SpoolError("the capture does not match its run seal")
    return records


def seal_run(run: Run) -> Path:
    """Seal the current task stream with its count and exact byte digest."""
    _raise_for_capture_failure(run)
    path = run.path / TASKS_FILE
    contents = _read_bytes(path)
    records = _parse_tasks(path, contents)
    _validate_sequence(path, records)
    return write_document(
        run,
        SEAL_DOCUMENT,
        {
            "schema_version": SCHEMA_VERSION,
            "run_id": run.token,
            "record_count": len(records),
            "tasks_sha256": hashlib.sha256(contents).hexdigest(),
        },
    )


def _validate_document_name(name: str) -> None:
    if DOCUMENT_PATTERN.fullmatch(name) is None:
        raise SpoolError("the document name is invalid")


def write_document(run: Run, name: str, value: Any) -> Path:
    """Write one document exactly once. A second write is an error, not an update."""
    _validate_document_name(name)
    try:
        contents = json.dumps(value, allow_nan=False, sort_keys=True, indent=2)
    except (TypeError, ValueError) as error:
        raise SpoolError(f"{name} is not valid JSON: {error}") from error
    path = run.path / f"{name}.json"
    if os.path.lexists(path):
        raise SpoolError(f"{name} was already written for this run")
    temporary = run.path / f".{name}.{secrets.token_hex(8)}.tmp"
    try:
        descriptor = os.open(
            temporary,
            os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW,
            0o600,
        )
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(contents)
        # A hard link fails when the name exists, so two writers racing for one
        # name cannot both succeed and the second cannot replace the first.
        try:
            os.link(temporary, path)
        except FileExistsError as error:
            raise SpoolError(f"{name} was already written for this run") from error
    except OSError as error:
        raise SpoolError(f"cannot write {name} for this run: {error}") from error
    finally:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass
    return path


def read_document(run: Run, name: str) -> Any:
    _validate_document_name(name)
    path = run.path / f"{name}.json"
    try:
        contents = _read_bytes(path).decode("utf-8")
        return json.loads(contents, parse_constant=_reject_json_constant)
    except UnicodeDecodeError as error:
        raise SpoolError(f"{name} is not UTF-8: {error}") from error
    except ValueError as error:
        raise SpoolError(f"{name} is not readable: {error}") from error
