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
            plan = spool.read_document(run, "plan")
            fragments = [
                spool.read_document(run, path.stem)
                for path in sorted(run.path.glob("observations_*.json"))
            ]
            task_count = len(spool.read_tasks(run))
        except spool.SpoolError as error:
            raise AnsibleError(str(error)) from error

        decision = deciding.reconcile(plan, fragments, run_id=run.token)
        observations = [
            record
            for fragment in fragments
            if isinstance(fragment, dict)
            for record in fragment.get("observations", [])
            if isinstance(record, dict)
        ]
        body = {
            "intent": plan.get("intents", []),
            "obligations": plan.get("obligations", []),
            "observations": observations,
        }
        counts = {
            "tasks": task_count,
            "obligations": len(plan.get("obligations", [])),
            "observations": len(observations),
        }

        directory = self._task.args.get("artifact_dir") or str(run.path / "artifacts")
        try:
            written = artifact.write(
                Path(directory),
                run.token,
                decision,
                body,
                runtime={
                    "ansible_core": ansible.release.__version__,
                    "collection": "converg.verify 0.1.0",
                },
            )
            public = artifact.public_result(run.token, decision, written, counts)
            spool.write_document(run, "verdict", public)
        except (artifact.ArtifactError, spool.SpoolError) as error:
            raise AnsibleError(str(error)) from error

        result["converg_result"] = public
        return result
