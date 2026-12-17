# SPDX-License-Identifier: GPL-3.0-or-later
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)
"""Record the tasks Ansible ran for later converg verification.

The controller opens the run spool before task execution starts. Each result is
reduced to task metadata, outcome flags, argument names, and the values claimed
by the action's adapter. Full argument dictionaries are never persisted.

At playbook start the callback marks the controller process non-dumpable, so a
process of the same user cannot attach to it or read its memory, where the
evidence ledger lives. The result is recorded in the ledger and printed on the
evidence line. Where it is unavailable converg still runs, and says so.

Every callback hook contains its own failure boundary. An internal error is
kept as a sticky callback failure and reported through Ansible's display, but
is never raised into Ansible's execution path.
"""
from __future__ import annotations

DOCUMENTATION = r"""
---
name: capture
type: aggregate
short_description: Record executed tasks for converg verification
version_added: "0.1.0"
description:
  - Records every task Ansible runs into a private run spool.
  - Stores argument names for every readable invocation.
  - Stores argument values only for fields claimed by a converg adapter.
options:
  base_dir:
    description: Directory that holds converg run spools.
    type: path
    default: .converg
    env:
      - name: CONVERG_CAPTURE_DIR
    ini:
      - section: callback_converg_capture
        key: base_dir
  playbooks:
    description:
      - Names of the top-level playbooks the callback captures. Empty means every
        playbook, which is the default.
      - A playbook not named opens no capture. The callback prints one notice for it at
        the end of the run and records none of its tasks.
      - The verification role in a playbook that is not named fails closed, because no
        capture is open.
      - A playbook that ran before the capture opened in the same invocation fails the run
        with C(CAPTURE_MISSING), because its tasks were not captured.
      - Once a capture is open, every later playbook of the same invocation is captured.
      - An entry with no directory part matches the playbook file name. An entry with a
        directory part matches the same file by its resolved path. Matching is exact and
        case sensitive. There are no wildcards.
    type: list
    elements: str
    default: []
    env:
      - name: CONVERG_CAPTURE_PLAYBOOKS
    ini:
      - section: callback_converg_capture
        key: playbooks
requirements:
  - Enable this callback before the playbook runs.
"""

import ctypes
import errno
import os
import sys
import time
from datetime import UTC, datetime
from typing import Any

from ansible import context
from ansible.plugins.callback import CallbackBase
from ansible.plugins.loader import module_loader
from ansible_collections.converg.verify.plugins.plugin_utils import adapters, adapting, spool

ANCHORING_ACTIONS = frozenset({
    "converg.verify.baseline", "converg.verify.seal", "converg.verify.observe",
    "converg.verify.decide"})
LEGACY_PREFIX = "ansible.legacy."
PR_GET_DUMPABLE = 3
PR_SET_DUMPABLE = 4


def recorded_action(task) -> str:
    """Return the fully qualified name of the module Ansible ran for a task.

    Adapters match exact names, so a short or redirected name is resolved the way
    Ansible resolved it, through the module loader and the task's collections. The
    task's resolved_action is never used: it names the action plugin, which a
    collection can route to another collection's read-only plugin. A module found only
    on the local module path has no collection and is recorded under ansible.legacy,
    so it can never match a vendor adapter. When the loader finds no module, fails, or
    returns something that is not a name, the name written in the playbook is kept.
    """
    written = str(task.action or "")
    try:
        found = module_loader.find_plugin_with_context(
            written, collection_list=getattr(task, "collections", None))
        resolved = found.resolved_fqcn if found.resolved else None
    except Exception:  # noqa: BLE001
        return written
    if not isinstance(resolved, str) or not resolved:
        return written
    if "." not in resolved:
        return LEGACY_PREFIX + resolved
    return str(resolved)


def _prctl(option: int) -> tuple[int, int]:
    """Call Linux prctl with its second argument zero. Return the result and errno."""
    libc = ctypes.CDLL(None, use_errno=True)
    ctypes.set_errno(0)
    result = libc.prctl(option, 0, 0, 0, 0)
    return result, ctypes.get_errno()


def scope_entries(value: Any) -> list[str]:
    """Normalise the playbooks setting. An empty result means no scope."""
    if value is None:
        return []
    if isinstance(value, str):
        value = value.split(",")
    return [entry for entry in (str(item).strip() for item in value) if entry]


def scope_matches(entries: list[str], file_name: str) -> bool:
    """Match a top-level playbook by exact name, or by resolved path for a path entry."""
    for entry in entries:
        if os.path.dirname(entry):
            if os.path.realpath(entry) == os.path.realpath(file_name):
                return True
        elif entry == os.path.basename(file_name):
            return True
    return False


def disable_dumping() -> str:
    """Make this process non-dumpable and report the state actually measured.

    A non-dumpable process refuses ptrace and /proc/<pid>/mem, environ and maps
    to any process without CAP_SYS_PTRACE, whatever the Yama setting. Forked
    workers inherit the flag; execve resets it for the programs they start.
    """
    if not sys.platform.startswith("linux"):
        return "unavailable:not-linux"
    try:
        result, error = _prctl(PR_SET_DUMPABLE)
        if result != 0:
            return f"unavailable:prctl-{errno.errorcode.get(error, str(error)).lower()}"
        result, error = _prctl(PR_GET_DUMPABLE)
    except (AttributeError, OSError):
        return "unavailable:no-prctl"
    if result != 0:
        return "unavailable:still-dumpable"
    return "nondumpable"


class CallbackModule(CallbackBase):
    CALLBACK_VERSION = 2.0
    CALLBACK_TYPE = "aggregate"
    CALLBACK_NAME = "converg.verify.capture"
    CALLBACK_NEEDS_ENABLED = True

    def __init__(self) -> None:
        super().__init__()
        spool.clear_capture_failure()
        spool.clear_capture_skipped()
        self._skipped: list[str] = []
        self._noticed: set[str] = set()
        self._scope_value = ""
        self._task_starts: dict[str, tuple[float, str]] = {}
        self._sequence = 0
        self._playbooks_started = 0
        self.capture_failed = False
        self.capture_error = ""

    def v2_playbook_on_start(self, playbook) -> None:
        """Open one run in the controller before Ansible forks workers."""
        self._playbooks_started += 1
        if self.capture_failed or spool.current_run() is not None:
            return
        try:
            try:
                configured = self.get_option("playbooks")
            except Exception:  # noqa: BLE001
                configured = os.environ.get(spool.ENV_CAPTURE_PLAYBOOKS)
            entries = scope_entries(configured)
            file_name = str(getattr(playbook, "_file_name", "") or "")
            if entries and not scope_matches(entries, file_name):
                self._skip(file_name, entries)
                return
            try:
                base_dir = self.get_option("base_dir")
            except Exception:  # noqa: BLE001
                base_dir = None
            scope = None
            if entries:
                scope = {"playbooks": entries, "opened_by": os.path.basename(file_name),
                         "skipped_before_open": list(self._skipped)}
            opened_at = spool.utc_timestamp()
            hardening = disable_dumping()
            spool.open_run(base_dir=base_dir, hardening=hardening, opened_at=opened_at,
                           scope=scope)
        except Exception as error:  # noqa: BLE001
            self._mark_failed("could not open the capture spool", error)
            return
        if hardening != "nondumpable":
            self._display.warning(
                f"converg could not make the controller process non-dumpable ({hardening}). "
                "A process running as the same user may read the evidence ledger. "
                "The evidence line records this."
            )

    def _skip(self, file_name: str, entries: list[str]) -> None:
        """Remember a playbook the capture scope left out, for workers and the notice."""
        name = os.path.basename(file_name) or file_name
        if name not in self._skipped:
            self._skipped.append(name)
        self._scope_value = ",".join(entries)
        names = ", ".join(self._skipped)
        subject = f"playbook {names} was" if len(self._skipped) == 1 else f"playbooks {names} were"
        os.environ[spool.ENV_CAPTURE_SKIPPED] = (
            f"{subject} skipped by the capture scope "
            f"({spool.ENV_CAPTURE_PLAYBOOKS}={self._scope_value})"
        )

    def v2_playbook_on_stats(self, stats) -> None:
        """Report an unverified capture without changing Ansible's exit code."""
        try:
            playbooks = context.CLIARGS.get("args", ())
            if self._playbooks_started < len(playbooks):
                return
            run = spool.current_run()
            if run is None:
                for name in self._skipped:
                    if name in self._noticed:
                        continue
                    self._noticed.add(name)
                    self._display.display(
                        f"converg: {name} ran outside the capture scope "
                        f"({spool.ENV_CAPTURE_PLAYBOOKS}={self._scope_value}); "
                        "its tasks were not verified."
                    )
                return
            if (run.path / "verdict.json").exists():
                return
            records = spool.read_tasks(run)
            if not records or (run.path / "missing_verdict.json").exists():
                return
            message = (
                "converg captured tasks but never reached a verdict. "
                "The change was NOT verified. The verification role probably did not run "
                "because of a tag filter, a host limit, or a playbook that ended early. "
                "Check those settings and rerun the playbook with the verification role included."
            )
            spool.write_document(
                run,
                "missing_verdict",
                {
                    "schema_version": spool.SCHEMA_VERSION,
                    "run_id": run.token,
                    "task_count": len(records),
                    "reason": message,
                },
            )
            self._display.error(message)
        except Exception as error:  # noqa: BLE001
            self._mark_failed("could not report a capture with no verdict", error)

    def v2_playbook_on_task_start(self, task, is_conditional: bool) -> None:
        """Keep the earliest dispatch for a UUID across hosts and loop items.

        This precedes execution, not each item's mutation. Keeping an earlier
        start for repeated UUIDs is conservative. Missing hooks stay unknown.
        """
        try:
            instant = (time.monotonic(), datetime.now(UTC).isoformat().replace("+00:00", "Z"))
            key = str(task._uuid or "")
            if key:
                self._task_starts.setdefault(key, instant)
        except Exception as error:  # noqa: BLE001
            self._mark_failed("could not record an Ansible task start", error)

    def v2_runner_on_ok(self, result) -> None:
        self._record(result)

    def v2_runner_on_failed(self, result, ignore_errors: bool = False) -> None:
        self._record(result, failed=True, ignored=ignore_errors)

    def v2_runner_on_skipped(self, result) -> None:
        self._record(result, skipped=True)

    def v2_runner_on_unreachable(self, result) -> None:
        self._record(result, unreachable=True)

    def v2_runner_item_on_ok(self, result) -> None:
        self._record(result, is_item=True)

    def v2_runner_item_on_failed(self, result) -> None:
        self._record(result, failed=True, is_item=True)

    def v2_runner_item_on_skipped(self, result) -> None:
        self._record(result, skipped=True, is_item=True)

    def _record(
        self,
        result,
        *,
        failed: bool = False,
        skipped: bool = False,
        unreachable: bool = False,
        ignored: bool = False,
        is_item: bool = False,
    ) -> None:
        try:
            run = spool.current_run()
            if run is None and self._skipped:
                # The capture scope left this playbook out; the stats notice names it.
                return
            if run is None:
                raise spool.SpoolError(
                    "the capture callback is enabled, but it has no open run spool"
                )

            payload = result.result or {}
            if not isinstance(payload, dict):
                raise TypeError("Ansible returned a non-dictionary task result")
            task_has_loop = getattr(result.task, "loop", None) is not None
            if not is_item and task_has_loop and isinstance(payload.get("results"), list):
                return

            self._anchor_result(run, result.task, payload, failed=failed,
                                skipped=skipped, unreachable=unreachable)
            self._sequence += 1
            record = self._build(
                result,
                payload,
                self._sequence,
                failed=failed,
                skipped=skipped,
                unreachable=unreachable,
                ignored=ignored,
                is_item=is_item,
            )
            spool.append_task(run, record)
        except Exception as error:  # noqa: BLE001
            self._mark_failed("could not record an Ansible task", error)

    def _anchor_result(self, run, task, payload, *, failed=False, skipped=False,
                       unreachable=False):
        action = str(task.resolved_action or task.action or "")
        if action not in ANCHORING_ACTIONS:
            return
        if task.no_log or payload.get("censored") or payload.get("_ansible_no_log"):
            spool.require_ledger(run).censored.add(action)
            return
        if (failed or skipped or unreachable or payload.get("failed")
                or payload.get("skipped") or payload.get("unreachable")):
            return
        reported = payload.get("converg_anchors", {})
        if not isinstance(reported, dict):
            raise spool.EvidenceIntegrityError("the converg result has no valid anchors")
        for name, digest in reported.items():
            if name == "evidence":
                spool.anchor_file(run, payload["converg_evidence_path"], reported_sha256=digest)
            else:
                spool.anchor_document(run, name, reported_sha256=digest)
        if action == "converg.verify.seal" and "seal" in reported:
            seal = spool.read_anchored(run, "seal")
            digests = spool.require_ledger(run).stream_digests
            count = seal.get("record_count")
            if (not isinstance(count, int) or isinstance(count, bool) or count != len(digests) - 1
                    or seal.get("tasks_sha256") != digests[count]):
                raise spool.EvidenceIntegrityError("tasks does not match the controller at seal")
            spool.checkpoint_tasks(run, count)

    def _build(
        self,
        result,
        payload: dict[str, Any],
        sequence: int,
        *,
        failed: bool,
        skipped: bool,
        unreachable: bool,
        ignored: bool,
        is_item: bool,
    ) -> dict[str, Any]:
        ended_monotonic = time.monotonic()
        ended_at = datetime.now(UTC).isoformat().replace("+00:00", "Z")
        task = result.task
        start = self._task_starts.get(str(task._uuid or ""))
        start_status = "paired" if start is not None else "missing"
        if start is not None and start[0] > ended_monotonic:
            start = None
            start_status = "invalid_order"
        action = recorded_action(task)
        adapter = adapters.for_action(action)
        args, available, rebuilt = self._arguments(
            payload, task, adapter, rebuild=not (skipped or unreachable)
        )
        raw_args = getattr(task, "args", None)
        vaulted: tuple[str, ...] = ()
        result_payload = payload
        if available:
            # Inline vault values are masked before any adapter sees the arguments.
            masked = adapting.mask_vaulted(args, raw_args, adapter)
            if masked is not None and getattr(adapter, "accepts_result", False):
                result_payload = adapting.mask_vaulted_result(payload, raw_args)
                if result_payload is None:
                    masked = None
            if masked is None:
                args, available = {}, False
            else:
                args, vaulted = masked
        fields = {}
        if adapter is not None and available:
            written = adapting.written_paths(adapter, raw_args)
            # The failure hook can receive a result without the failed flag.
            if failed or unreachable:
                result_payload = {**result_payload, "failed": True}
            fields = (adapter.extract(args, result=result_payload, written=written)
                      if getattr(adapter, "accepts_result", False) else adapter.extract(args, written=written))
            if written is None:
                fields.update(written_check="skipped", alias_check="skipped",
                              checks_skip_reason=adapting.written_skip_reason(raw_args))
            else:
                fields["alias_conflicts"] = adapting.alias_conflicts(adapter, raw_args)
        elif adapter is not None and not (
            task.no_log or payload.get("censored") or payload.get("_ansible_no_log")
        ):
            reason = adapting.written_skip_reason(getattr(task, "args", None))
            if reason is not None:
                fields.update(written_check="skipped", alias_check="skipped",
                              checks_skip_reason=reason)
        if rebuilt and adapting.may_hold_device_secrets(adapter):
            withhold = getattr(adapter, "withhold_invalid", None)
            if withhold is None:
                args, available, fields = {}, False, {}
            else:
                fields = withhold(fields)
        if adapter is not None and available and vaulted:
            fields["vaulted_paths"] = list(vaulted)
        delegated_to = self._delegated_to(task)

        return {
            "sequence": sequence,
            "action": action,
            "resolved_action": str(task.resolved_action or ""),
            "host": delegated_to or self._inventory_host_name(result),
            "inventory_host": self._inventory_host_name(result),
            "play": self._play(task),
            "task_name": str(task.name or ""),
            "task_uuid": str(task._uuid or ""),
            "source": self._source(task),
            "timestamp": ended_at,
            "started_at": start[1] if start is not None else None,
            "ended_at": ended_at,
            "started_monotonic": start[0] if start is not None else None,
            "ended_monotonic": ended_monotonic,
            "start_status": start_status,
            "delegated_to": delegated_to,
            "arg_keys": sorted(args, key=str) if available else [],
            "fields": fields,
            "args_available": available,
            "check_mode": bool(task.check_mode),
            "loop_index": self._loop_index(payload) if is_item else None,
            "changed": bool(payload.get("changed", False)),
            "failed": bool(failed or payload.get("failed", False)),
            "skipped": bool(skipped or payload.get("skipped", False)),
            "unreachable": bool(unreachable or payload.get("unreachable", False)),
            "ignored": bool(ignored),
        }

    @staticmethod
    def _arguments(
        payload: dict[str, Any], task, adapter, *, rebuild: bool
    ) -> tuple[dict[str, Any], bool, bool]:
        """Return masked module arguments, whether they are readable, and whether rebuilt.

        The module's own `invocation` is used whenever it is present. Without it, only
        an adapter action's arguments are rebuilt, from the task, through the vendor's
        argument spec and the module's `no_log` masking.
        """
        if task.no_log or payload.get("censored") or payload.get("_ansible_no_log"):
            return {}, False, False
        if "invocation" in payload:
            invocation = payload.get("invocation")
            if not isinstance(invocation, dict):
                return {}, False, False
            args = invocation.get("module_args")
            if not isinstance(args, dict):
                return {}, False, False
            return args, True, False
        if adapter is None or not rebuild:
            return {}, False, False
        args = adapting.task_module_arguments(adapter, getattr(task, "args", None))
        if args is None:
            return {}, False, False
        return args, True, True

    @staticmethod
    def _inventory_host_name(result) -> str:
        try:
            return str(result.host.get_name())
        except Exception:  # noqa: BLE001
            return ""

    @staticmethod
    def _source(task) -> str:
        try:
            return str(task.get_path() or "")
        except Exception:  # noqa: BLE001
            return ""

    @staticmethod
    def _play(task) -> str:
        try:
            play = task.get_play()
            return str(play.get_name() or "")
        except Exception:  # noqa: BLE001
            return ""

    @staticmethod
    def _delegated_to(task) -> str | None:
        value = task.delegate_to
        return str(value) if value else None

    @staticmethod
    def _loop_index(payload: dict[str, Any]) -> int | None:
        loop = payload.get("ansible_loop")
        if isinstance(loop, dict) and isinstance(loop.get("index0"), int):
            return loop["index0"]
        index_variable = payload.get("ansible_index_var")
        if isinstance(index_variable, str) and isinstance(payload.get(index_variable), int):
            return payload[index_variable]
        return None

    def _mark_failed(self, context: str, error: Exception) -> None:
        self.capture_failed = True
        if not self.capture_error:
            self.capture_error = f"{context}: {error}"
        try:
            spool.mark_capture_failed(spool.current_run(), self.capture_error)
        except Exception as marker_error:  # noqa: BLE001
            os.environ[spool.ENV_CAPTURE_FAILED] = self.capture_error
            if "failure marker write failed" not in self.capture_error:
                self.capture_error += f"; failure marker write failed: {marker_error}"
        try:
            self._display.warning(f"converg capture failed: {self.capture_error}")
        except Exception as display_error:  # noqa: BLE001
            if "display warning failed" not in self.capture_error:
                self.capture_error += f"; display warning failed: {display_error}"
