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
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from ansible_collections.converg.verify.plugins.plugin_utils.records import SCHEMA_VERSION

ENV_BASE_DIR = "CONVERG_CAPTURE_DIR"
ENV_CAPTURE_FAILED = "CONVERG_CAPTURE_FAILED"
ENV_CAPTURE_PLAYBOOKS = "CONVERG_CAPTURE_PLAYBOOKS"
# Set by the callback when the capture scope skipped a playbook and no run is open.
ENV_CAPTURE_SKIPPED = "CONVERG_CAPTURE_SKIPPED"
DEFAULT_BASE_DIR = ".converg"
TASKS_FILE = "tasks.jsonl"
RUN_DOCUMENT = "run"
SEAL_DOCUMENT = "seal"
CAPTURE_FAILURE_DOCUMENT = "capture_failure"
TOKEN_PATTERN = re.compile(r"[0-9a-f]{32}")
DOCUMENT_PATTERN = re.compile(r"[a-z][a-z0-9_]{0,63}")
EVIDENCE_DOCUMENTS = ("run", "seal", "plan", "verdict")
UNRECORDED_HARDENING = "unavailable:not-recorded"
# The published evidence line. Its format is frozen: pipelines parse it.
EVIDENCE_LINE = re.compile(
    r"converg evidence: run (?P<run_id>[0-9a-f]{32}) head (?P<head>[0-9a-f]{64}) "
    r"evidence (?P<evidence>converg-[0-9a-f]{32}\.json) sha256 (?P<sha256>[0-9a-f]{64}) "
    r"hardening=(?P<hardening>nondumpable|unavailable:[a-z0-9-]+)"
)

_CURRENT: Run | None = None
_LEDGER: Ledger | None = None


class SpoolError(Exception):
    """The spool is missing, unreadable, or being used in an unsafe way."""


class EvidenceIntegrityError(SpoolError):
    """Stored bytes cannot be vouched for by the controller."""

    def __init__(self, detail: str):
        # A decide-time detail reaches the published summary through
        # sanitize_message, which cuts a message at the first run of 32 or more
        # letters and digits because such a run may be a credential. A fragment
        # name carries 32 hex digits of the hashed device name, so the name is
        # shown in groups of eight to keep it, and the instruction after it,
        # in the summary. The sanitizer itself stays strict.
        detail = re.sub(r"observations_([0-9a-f]{32})",
                        lambda match: "observations_ " + " ".join(
                            match[1][offset:offset + 8] for offset in range(0, 32, 8)), detail)
        # The detail is what a verdict problem carries; the code is added once, where
        # the problem is published or refused.
        self.detail = (f"{detail}. Find the task that changed or hid this evidence; "
                       "converg cannot judge edited evidence")
        super().__init__(f"INTEGRITY_FAILED: {self.detail}.")


@dataclass(frozen=True)
class Written:
    path: Path
    sha256: str


@dataclass(frozen=True)
class Anchor:
    name: str
    sha256: str
    path: str | None = None


@dataclass
class Ledger:
    """Controller memory only. Workers inherit a snapshot when Ansible forks."""

    run_id: str
    owner_pid: int
    anchors: dict[str, Anchor] = field(default_factory=dict)
    stream: Any = field(default_factory=hashlib.sha256, repr=False)
    stream_digests: list[str] = field(default_factory=lambda: [hashlib.sha256().hexdigest()])
    censored: set[str] = field(default_factory=set)
    hardening: str = UNRECORDED_HARDENING
    sealed_tasks: tuple[int, str] | None = None

    def documents(self) -> dict[str, str]:
        return {name: anchor.sha256 for name, anchor in self.anchors.items()}

    def tasks_checkpoint(self) -> dict[str, Any] | None:
        """The task stream as of seal. Later records are converg's own role tasks."""
        if self.sealed_tasks is None:
            return None
        return {"record_count": self.sealed_tasks[0], "sha256": self.sealed_tasks[1]}

    def head(self) -> str:
        """The witness over every anchor present now; see evidence_head."""
        return evidence_head(self.run_id, self.documents(), self.tasks_checkpoint())


def evidence_head(run_id: str, documents: dict[str, str], tasks: dict[str, Any] | None) -> str:
    """sha256 of the canonical witness payload. Key order never matters."""
    payload = {"schema_version": SCHEMA_VERSION, "run_id": run_id,
               "documents": documents, "tasks": tasks}
    return hashlib.sha256(canonical_bytes(payload)).hexdigest()


def evidence_line(current: Ledger, head: str) -> str | None:
    """The one published line, or None before decide anchored an evidence file."""
    anchor = current.anchors.get("evidence")
    if anchor is None or anchor.path is None:
        return None
    return (f"converg evidence: run {current.run_id} head {head} "
            f"evidence {Path(anchor.path).name} sha256 {anchor.sha256} "
            f"hardening={current.hardening}")


def parse_evidence_line(text: str, run_id: str | None = None) -> dict[str, str]:
    """Find the one evidence line in text, such as a job's stdout.

    With a run id, lines for other runs are ignored, so a log that holds several runs
    can be passed whole. Exactly one line must name the run; a duplicate is refused,
    never guessed between.
    """
    if run_id is not None and (not isinstance(run_id, str) or TOKEN_PATTERN.fullmatch(run_id) is None):
        raise SpoolError("the run id must be the 32 character run id")
    matches = [match.groupdict() for match in EVIDENCE_LINE.finditer(str(text))]
    if run_id is None:
        if len(matches) != 1:
            raise SpoolError("the text must hold exactly one converg evidence line")
        return matches[0]
    selected = [match for match in matches if match["run_id"] == run_id]
    if not selected:
        raise SpoolError(f"the text holds no converg evidence line for run {run_id}")
    if len(selected) > 1:
        raise SpoolError(f"the text holds {len(selected)} converg evidence lines for run {run_id}; "
                         "it must hold exactly one")
    return selected[0]


RUN_STATES = ("capture_failed", "completed", "missing_verdict", "incomplete")


@dataclass(frozen=True)
class RunState:
    """One run directory under a capture directory, as the evidence check sees it."""

    run_id: str
    state: str
    opened_at: datetime | None
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return {"run_id": self.run_id, "state": self.state,
                "opened_at": (self.opened_at.isoformat(timespec="microseconds").replace("+00:00", "Z")
                              if self.opened_at is not None else None),
                "detail": self.detail}


def evidence_file_name(run_id: str) -> str:
    return f"converg-{run_id}.json"


def _opened_at(path: Path) -> datetime | None:
    """The run document's opened_at as an aware time, or None when it cannot be read."""
    try:
        document = json.loads(_read_bytes(path / f"{RUN_DOCUMENT}.json"),
                              parse_constant=_reject_json_constant)
        value = document["opened_at"]
        opened = datetime.fromisoformat(value)
    except (SpoolError, KeyError, TypeError, UnicodeDecodeError, ValueError):
        return None
    return opened if opened.tzinfo is not None else None


def _run_state(path: Path, evidence: Path) -> tuple[str, str]:
    if os.path.lexists(path / f"{CAPTURE_FAILURE_DOCUMENT}.json"):
        return "capture_failed", "the capture callback failed during this run"
    if os.path.lexists(path / "verdict.json"):
        if os.path.lexists(evidence):
            return "completed", "verdict and evidence file present"
        return "incomplete", "verdict without evidence file in artifact_dir"
    if os.path.lexists(path / "missing_verdict.json"):
        return "missing_verdict", "tasks were captured but the verification role never decided"
    return "incomplete", "no verdict: the run is still open, or it ended before a verdict"


def list_runs(capture_dir: Path | str, artifact_dir: Path | str) -> list[RunState]:
    """Every run under a capture directory: token-named directories, never symlinks."""
    root = Path(capture_dir)
    artifacts = Path(artifact_dir)
    try:
        entries = sorted(os.scandir(root), key=lambda entry: entry.name)
    except OSError as error:
        raise SpoolError(f"cannot list the capture directory {root}: {error}") from error
    runs = []
    for entry in entries:
        # A symlink is never a run, even when it points at one.
        if TOKEN_PATTERN.fullmatch(entry.name) is None or not entry.is_dir(follow_symlinks=False):
            continue
        path = root / entry.name
        state, detail = _run_state(path, artifacts / evidence_file_name(entry.name))
        runs.append(RunState(entry.name, state, _opened_at(path), detail))
    return runs


def select_witnessed_run(text: str, runs: list[RunState], own_token: str | None = None) -> str:
    """Return the run the witness text names last, or refuse with the reason.

    The witness text, never a file time, chooses the run: a job log is append-only
    and its last evidence line is the newest verdict the job published. Every other
    run must be provably older. A newer run that never decided, or that decided
    without a line in the witness text, is refused. The invocation's own run is the
    only one left out.
    """
    lines = [match.groupdict() for match in EVIDENCE_LINE.finditer(str(text))]
    if not lines:
        raise SpoolError("no converg evidence line in the witness text")
    counts: dict[str, int] = {}
    for line in lines:
        counts[line["run_id"]] = counts.get(line["run_id"], 0) + 1
    for run_id, count in counts.items():
        if count > 1:
            raise SpoolError(f"the text holds {count} converg evidence lines for run {run_id}; "
                             "it must hold exactly one")
    candidate = lines[-1]["run_id"]
    states = {run.run_id: run for run in runs}
    chosen = states.get(candidate)
    if chosen is None:
        raise SpoolError(f"the witnessed run {candidate} is not in the capture directory")
    if chosen.state != "completed":
        raise SpoolError(f"the witnessed run {candidate} is {chosen.state}")
    if chosen.opened_at is None:
        raise SpoolError(f"run {candidate} has no opened_at and cannot be ordered against the other runs")
    for run in runs:
        if run.run_id in (candidate, own_token):
            continue
        if run.opened_at is None or run.opened_at == chosen.opened_at:
            raise SpoolError(f"run {run.run_id} ({run.state}) cannot be ordered against the "
                             f"witnessed run {candidate}, so converg cannot say it is older")
        if run.opened_at < chosen.opened_at:
            continue
        if run.state != "completed":
            opened = run.to_dict()["opened_at"]
            raise SpoolError(f"a newer run {run.run_id} opened at {opened} did not reach a verdict "
                             f"({run.state}); the newest completed run is not the newest run")
        raise SpoolError(f"run {run.run_id} completed after the witnessed run but is not the last "
                         "evidence line in the witness text")
    return candidate


def read_witnessed(path: Path | str, sha256: str) -> Any:
    """Read a JSON document whose bytes must equal a digest the witness covered."""
    contents = _read_bytes(Path(path))
    if hashlib.sha256(contents).hexdigest() != sha256:
        raise SpoolError(f"{Path(path).name} changed during the check")
    try:
        return json.loads(contents, parse_constant=_reject_json_constant)
    except (UnicodeDecodeError, ValueError):
        raise SpoolError(f"{Path(path).name} is not a readable document") from None


def evidence_document_names(path: Path) -> list[str]:
    """Every converg evidence document present in one run directory."""
    names = {name for name in EVIDENCE_DOCUMENTS if os.path.lexists(path / f"{name}.json")}
    names.update(item.stem for item in path.glob("observations_*.json"))
    names.update(item.stem for item in path.glob("baseline_*.json"))
    return sorted(names)


def recompute_witness(run_path: Path | str, evidence_path: Path | str) -> dict[str, Any]:
    """Recompute both published heads from the files, as the documented recipe does."""
    path = Path(run_path)
    if TOKEN_PATTERN.fullmatch(path.name) is None:
        raise SpoolError("the run directory must be named by its 32 character run id")
    names = evidence_document_names(path)
    if not {"run", "seal", "plan"} <= set(names):
        raise SpoolError("the run directory has no run, seal and plan documents")
    documents = {name: hashlib.sha256(_read_bytes(path / f"{name}.json")).hexdigest()
                 for name in names}
    evidence = _read_bytes(Path(evidence_path))
    try:
        count = json.loads(_read_bytes(path / f"{SEAL_DOCUMENT}.json"))["record_count"]
    except (KeyError, TypeError, UnicodeDecodeError, ValueError):
        raise SpoolError("the run seal has no record count") from None
    if not isinstance(count, int) or isinstance(count, bool) or count < 0:
        raise SpoolError("the run seal has no record count")
    lines = _read_bytes(path / TASKS_FILE).splitlines(keepends=True)
    tasks = {"record_count": count, "sha256": hashlib.sha256(b"".join(lines[:count])).hexdigest()}
    decide_documents = {name: digest for name, digest in documents.items() if name != "verdict"}
    documents["evidence"] = hashlib.sha256(evidence).hexdigest()
    return {
        "run_id": path.name,
        "head": evidence_head(path.name, documents, tasks),
        "decide_head": evidence_head(path.name, decide_documents, tasks),
        "evidence": {"filename": Path(evidence_path).name, "sha256": documents["evidence"]},
        "documents": documents,
        "tasks": tasks,
    }


def ledger() -> Ledger | None:
    return _LEDGER


def require_ledger(run: Run) -> Ledger:
    current = ledger()
    if current is None or current.run_id != run.token:
        raise EvidenceIntegrityError("no evidence ledger for this run: the capture callback "
                                     "that opened this run did not anchor its evidence")
    return current


def _owner(run: Run) -> Ledger:
    current = require_ledger(run)
    if os.getpid() != current.owner_pid:
        raise EvidenceIntegrityError("only the controller may anchor evidence")
    return current


def _anchor(run: Run, name: str, path: Path, reported_sha256: str, *, external=False) -> None:
    current = _owner(run)
    if name in current.anchors:
        raise EvidenceIntegrityError(f"{name} was already anchored")
    try:
        contents = _read_bytes(path)
    except SpoolError:
        raise EvidenceIntegrityError(f"{name} cannot be read for anchoring") from None
    digest = hashlib.sha256(contents).hexdigest()
    if digest != reported_sha256:
        raise EvidenceIntegrityError(f"{name} differs from the bytes the action wrote")
    current.anchors[name] = Anchor(name, digest, str(path) if external else None)


def anchor_document(run: Run, name: str, *, reported_sha256: str) -> None:
    _validate_document_name(name)
    _anchor(run, name, run.path / f"{name}.json", reported_sha256)


def anchor_file(run: Run, path: str | Path, *, reported_sha256: str) -> None:
    _anchor(run, "evidence", Path(path).absolute(), reported_sha256, external=True)


def _anchored_bytes(run: Run, name: str) -> bytes:
    current = require_ledger(run)
    anchor = current.anchors.get(name)
    if anchor is None:
        reason = " (a converg result was censored by no_log)" if current.censored else ""
        raise EvidenceIntegrityError(f"{name} is not anchored{reason}")
    path = Path(anchor.path) if anchor.path is not None else run.path / f"{name}.json"
    try:
        contents = _read_bytes(path)
    except SpoolError:
        raise EvidenceIntegrityError(f"{name} is anchored but missing or unreadable") from None
    if hashlib.sha256(contents).hexdigest() != anchor.sha256:
        raise EvidenceIntegrityError(f"{name} differs from the bytes the controller anchored")
    return contents


def read_anchored(run: Run, name: str) -> Any:
    contents = _anchored_bytes(run, name)
    try:
        return json.loads(contents, parse_constant=_reject_json_constant)
    except (UnicodeDecodeError, ValueError):
        raise EvidenceIntegrityError(f"{name} is not a readable document") from None


def verify_evidence_file(run: Run, verdict_record: dict) -> None:
    contents = _anchored_bytes(run, "evidence")
    metadata = verdict_record.get("artifact") if isinstance(verdict_record, dict) else None
    if (not isinstance(metadata, dict)
            or metadata.get("body_sha256") != hashlib.sha256(contents).hexdigest()):
        raise EvidenceIntegrityError("evidence does not match the verdict artifact digest")


def verify_stream(run: Run, *, prefix: bool = False) -> None:
    current = require_ledger(run)
    try:
        contents = _read_bytes(run.path / TASKS_FILE)
    except SpoolError:
        raise EvidenceIntegrityError("tasks is missing or unreadable") from None
    count = len(current.stream_digests) - 1
    lines = contents.splitlines(keepends=True)
    if prefix:
        contents = b"".join(lines[:count])
    if (len(lines) < count or (not prefix and len(lines) != count)
            or hashlib.sha256(contents).hexdigest() != current.stream_digests[-1]):
        raise EvidenceIntegrityError("tasks differs from the stream the controller anchored")


def unanchored_evidence(run: Run) -> list[str]:
    current = require_ledger(run)
    return [name for name in evidence_document_names(run.path) if name not in current.anchors]


def checkpoint_tasks(run: Run, count: int) -> None:
    """Keep the stream digest the seal was cross-checked against."""
    current = _owner(run)
    current.sealed_tasks = (count, current.stream_digests[count])


@dataclass(frozen=True)
class Run:
    token: str = field(repr=False)
    path: Path = field(repr=False)

    def __str__(self) -> str:
        return f"Run({self.token[:8]}...)"


def default_base_dir() -> Path:
    return Path(os.environ.get(ENV_BASE_DIR) or DEFAULT_BASE_DIR)


def utc_timestamp() -> str:
    """The controller's UTC wall clock in ISO 8601 with microseconds, as task records use."""
    return datetime.now(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _validate_scope(scope: Any) -> None:
    """A capture scope is the three keys the callback writes, with string values only."""
    lists = ("playbooks", "skipped_before_open")
    if (not isinstance(scope, dict) or set(scope) != {"playbooks", "opened_by", *lists}
            or not isinstance(scope["opened_by"], str)
            or not all(isinstance(scope[key], list)
                       and all(isinstance(item, str) for item in scope[key]) for key in lists)):
        raise SpoolError("the capture scope must hold playbooks, opened_by and "
                         "skipped_before_open as strings")


def open_run(base_dir: Path | str | None = None, *,
             hardening: str = UNRECORDED_HARDENING,
             opened_at: str | None = None,
             scope: dict[str, Any] | None = None) -> Run:
    """Create a new run directory and make it the current run for this process.

    The run document records when the run opened, on the controller's clock, and the
    capture scope that opened it. It is anchored at once, so both are in the evidence head.
    """
    global _CURRENT, _LEDGER
    if scope is not None:
        _validate_scope(scope)
    if opened_at is None:
        opened_at = utc_timestamp()
    elif not isinstance(opened_at, str):
        raise SpoolError("opened_at must be a timestamp string")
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
    _LEDGER = Ledger(token, os.getpid(), hardening=hardening)
    written = write_document(
        run,
        RUN_DOCUMENT,
        {"schema_version": SCHEMA_VERSION, "run_id": token, "opened_at": opened_at,
         "capture_scope": scope},
    )
    anchor_document(run, RUN_DOCUMENT, reported_sha256=written.sha256)
    _CURRENT = run
    return _CURRENT


def attach_run(base_dir: Path | str, token: str) -> Run:
    """Reattach to an existing run. Used only by tests and by replay."""
    global _CURRENT, _LEDGER
    _LEDGER = None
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
    global _CURRENT, _LEDGER
    _CURRENT = None
    _LEDGER = None


def clear_capture_failure() -> None:
    """Clear controller-local failure state before a new invocation starts."""
    os.environ.pop(ENV_CAPTURE_FAILED, None)


def clear_capture_skipped() -> None:
    """Clear the capture scope's skipped-playbook note before a new invocation starts."""
    os.environ.pop(ENV_CAPTURE_SKIPPED, None)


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
        skipped = os.environ.get(ENV_CAPTURE_SKIPPED, "").strip()
        if skipped:
            raise SpoolError(
                f"no converg capture is open. This invocation's {skipped}. Name the "
                "playbook that holds the change and the verification role, or clear the scope."
            )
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
    current = _owner(run) if ledger() is not None else None
    path = run.path / TASKS_FILE
    try:
        descriptor = os.open(path, os.O_APPEND | os.O_WRONLY | os.O_NOFOLLOW)
        with os.fdopen(descriptor, "a", encoding="utf-8") as handle:
            handle.write(line + "\n")
    except OSError as error:
        raise SpoolError(f"cannot append to the capture file {path}: {error}") from error

    if current is not None:
        current.stream.update((line + "\n").encode("utf-8"))
        current.stream_digests.append(current.stream.hexdigest())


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


def seal_run(run: Run) -> Written:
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


def write_document(run: Run, name: str, value: Any) -> Written:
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
    return Written(path, hashlib.sha256(contents.encode("utf-8")).hexdigest())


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
