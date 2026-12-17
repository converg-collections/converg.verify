# SPDX-License-Identifier: GPL-3.0-or-later
"""Decide, write the evidence file, and publish a result without failing."""

from __future__ import annotations

from pathlib import Path

from ansible.errors import AnsibleError
from ansible.plugins.action import ActionBase


class ActionModule(ActionBase):
    TRANSFERS_FILES = False
    _requires_connection = False

    def run(self, tmp=None, task_vars=None):
        import ansible.release
        from ansible_collections.converg.verify.plugins.plugin_utils import (
            artifact,
            deciding,
            spool,
        )

        result = super().run(tmp, task_vars)
        result["changed"] = False

        unknown = set(self._task.args) - {"artifact_dir"}
        if unknown:
            names = ", ".join(sorted(unknown))
            raise AnsibleError(f"converg.verify.decide does not accept: {names}")

        try:
            run = spool.require_run()
            plan, fragments, problems, capture = deciding.load_sealed(run)
            try:
                spool.verify_stream(run)
                task_count = len(spool.read_tasks(run))
            except spool.SpoolError as error:
                problems.insert(0, ("INTEGRITY_FAILED", getattr(error, "detail", str(error))))
                task_count, capture = 0, None
        except spool.SpoolError as error:
            raise AnsibleError(str(error)) from error

        try:
            decision = deciding.reconcile(plan, fragments, run_id=run.token, problems=problems)
            body, counts = deciding.build_body_and_counts(plan, fragments)
        except RecursionError as error:
            raise AnsibleError(deciding.TOO_DEEP) from error
        counts["tasks"] = task_count

        directory = self._task.args.get("artifact_dir") or str(run.path / "artifacts")
        try:
            written = artifact.write(
                Path(directory),
                run.token,
                decision,
                body,
                runtime={
                    "ansible_core": ansible.release.__version__,
                    "collection": "converg.verify 0.1.1",
                },
                capture=capture,
            )
            public = artifact.public_result(run.token, decision, written, counts)
            stored = spool.write_document(run, "verdict", public)
        except (artifact.ArtifactError, spool.SpoolError) as error:
            raise AnsibleError(str(error)) from error

        result["converg_anchors"] = {"verdict": stored.sha256, "evidence": written.digest}
        result["converg_evidence_path"] = str(written.path.absolute())
        current = spool.ledger()
        if current is not None and current.run_id == run.token:
            # The decide-time witness: run, seal, plan, fragments and the task checkpoint.
            result["converg_evidence_head"] = current.head()
        result["converg_result"] = public
        return result
