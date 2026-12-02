# SPDX-License-Identifier: GPL-3.0-or-later
"""Fail the play from the verdict stored in the private run spool."""

from __future__ import annotations

import json
import os
from collections.abc import Mapping

from ansible.errors import AnsibleError
from ansible.plugins.action import ActionBase
from ansible.utils.display import Display

display = Display()


class ActionModule(ActionBase):
    TRANSFERS_FILES = False
    _requires_connection = False

    def run(self, tmp=None, task_vars=None):
        result = super().run(tmp, task_vars)
        result["changed"] = False

        unknown = set(self._task.args) - {"mode"}
        if unknown:
            names = ", ".join(sorted(unknown))
            raise AnsibleError(f"converg.verify.enforce does not accept: {names}")
        mode = str(self._task.args.get("mode", "enforce"))
        if mode not in {"enforce", "audit"}:
            raise AnsibleError("converg mode must be enforce or audit")

        # The witness is published before any judgement, so the line reaches stdout
        # on PASS, on FAIL, and when the evidence is refused.
        self._publish_witness(result)
        return self._judge(result, mode)

    @staticmethod
    def _publish_witness(result):
        """Return the controller's anchors and print the one frozen evidence line."""
        from ansible_collections.converg.verify.plugins.plugin_utils import spool

        run = spool.current_run()
        current = spool.ledger()
        if run is None or current is None or current.run_id != run.token:
            return
        head = current.head()
        result["converg_evidence_head"] = head
        result["converg_anchors"] = current.documents()
        result["converg_task_checkpoint"] = current.tasks_checkpoint()
        result["converg_hardening"] = current.hardening
        line = spool.evidence_line(current, head)
        if line is not None:
            display.display(line)

    def _judge(self, result, mode):
        from ansible_collections.converg.verify.plugins.plugin_utils import (
            artifact,
            deciding,
            planning,
            preservation,
            spool,
            verdict,
        )

        try:
            run = spool.require_run()
            spool.require_ledger(run)
            spool.verify_stream(run)
            verdict_record = spool.read_anchored(run, "verdict")
            spool.verify_evidence_file(run, verdict_record)
        except spool.SpoolError as error:
            run = spool.current_run()
            if run is not None and not os.path.lexists(run.path / "verdict.json"):
                raise AnsibleError(
                    "the converg decide step did not run, so there is no stored verdict"
                ) from error
            raise AnsibleError(str(error)) from error

        if not isinstance(verdict_record, Mapping):
            raise AnsibleError("the stored converg verdict is malformed")
        if verdict_record.get("run_id") != run.token:
            raise AnsibleError("the stored converg verdict belongs to a different run")
        status = verdict_record.get("status")
        codes = verdict_record.get("failure_codes")
        if status not in {"PASS", "FAIL"} or not isinstance(codes, list):
            raise AnsibleError("the stored converg verdict is malformed")
        if status == "PASS" and codes:
            raise AnsibleError("the stored converg verdict contradicts itself")

        try:
            sealed_plan, fragments, problems, capture = deciding.load_sealed(run)
            if problems:
                raise AnsibleError(f"INTEGRITY_FAILED: {problems[0][1]}.")
        except spool.SpoolError as error:
            raise AnsibleError(str(error)) from error

        report = verdict_record.get("preservation")
        try:
            if report is not None:
                preservation.validate_result(report, status, codes)
            if sealed_plan is not None:
                try:
                    planning.verify_plan(sealed_plan, run_id=run.token)
                except planning.PlanIntegrityError:
                    if status == "PASS":
                        raise
                    sealed_plan = None
            verdict.validate_scope(verdict_record.get("scope"), verdict_record.get("summary"),
                                   report, status, plan=sealed_plan)
            if report is None and status == "PASS":
                raise ValueError("passing verdict needs explicit preservation policy evidence")
        except (KeyError, TypeError, ValueError, planning.PlanIntegrityError) as error:
            raise AnsibleError(f"invalid stored scope or preservation result: {error}") from error

        # Keep replay last so each existing check retains its own diagnostic.
        if status == "PASS":
            mismatch = "the stored converg verdict does not match the evidence"
            try:
                decision = deciding.reconcile(sealed_plan, fragments, run_id=run.token)
            except RecursionError as error:
                raise AnsibleError(deciding.TOO_DEEP) from error
            if decision.status != "PASS":
                raise AnsibleError(mismatch)

            try:
                body, counts = deciding.build_body_and_counts(sealed_plan, fragments)
                recomputed = artifact.recomputed_result(decision, body, capture=capture)
                recomputed["counts"] = counts
                recomputed = json.loads(json.dumps(recomputed))
            # The artifact raises only ArtifactError, also for a value nested too deep to walk.
            # The others come from building the replay body out of the stored documents and
            # from the JSON round trip.
            except (artifact.ArtifactError, AttributeError, KeyError, TypeError, ValueError) as error:
                raise AnsibleError(mismatch) from error

            if set(verdict_record) != set(recomputed) | {"run_id", "artifact"}:
                raise AnsibleError(mismatch)
            stored_counts = verdict_record.get("counts")
            if not isinstance(stored_counts, Mapping) or set(stored_counts) != {
                "tasks", "obligations", "observations",
            }:
                raise AnsibleError(mismatch)
            stored = {key: verdict_record[key] for key in recomputed}
            # Task counts come from the capture stream, outside these replay inputs.
            stored["counts"] = {key: stored_counts[key] for key in recomputed["counts"]}
            if stored != recomputed:
                raise AnsibleError(mismatch)

        result["converg_status"] = status
        if mode == "enforce" and status != "PASS":
            named_codes = ", ".join(str(code) for code in codes) or "unknown"
            summary = str(verdict_record.get("summary", ""))
            stored_artifact = verdict_record.get("artifact")
            filename = stored_artifact.get("filename") if isinstance(stored_artifact, Mapping) else None
            raise AnsibleError(
                f"converg did not pass this change ({status}: {named_codes}). "
                f"{summary} The evidence is in {filename or 'the run spool'}."
            )
        return result
