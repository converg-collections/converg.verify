# SPDX-License-Identifier: GPL-3.0-or-later
"""Compare a run's files with the witness converg published while it ran."""

from __future__ import annotations

import re

from ansible.errors import AnsibleError
from ansible.plugins.action import ActionBase

HEAD = re.compile(r"[0-9a-f]{64}")


class ActionModule(ActionBase):
    TRANSFERS_FILES = False
    _requires_connection = False

    def run(self, tmp=None, task_vars=None):
        from ansible_collections.converg.verify.plugins.plugin_utils import spool

        result = super().run(tmp, task_vars)
        result["changed"] = False

        args = self._task.args
        unknown = set(args) - {"run_dir", "evidence", "line", "head"}
        if unknown:
            names = ", ".join(sorted(unknown))
            raise AnsibleError(f"converg.verify.check_evidence does not accept: {names}")
        for name in ("run_dir", "evidence"):
            if not isinstance(args.get(name), str) or not args[name]:
                raise AnsibleError(f"converg.verify.check_evidence needs {name}")
        if ("line" in args) == ("head" in args):
            raise AnsibleError("converg.verify.check_evidence needs exactly one of line or head")

        if "line" in args:
            try:
                published = spool.parse_evidence_line(args["line"])
            except spool.SpoolError as error:
                raise AnsibleError(str(error)) from error
        else:
            head = str(args["head"]).strip()
            if HEAD.fullmatch(head) is None:
                raise AnsibleError("head must be the 64 character converg evidence head")
            published = {"head": head}

        try:
            recomputed = spool.recompute_witness(args["run_dir"], args["evidence"])
        except spool.SpoolError as error:
            raise AnsibleError(f"converg cannot recompute the evidence head: {error}") from error

        # A line always carries the final head. A bare head may come from either
        # published result: decide's, before the verdict existed, or enforce's.
        matched = None
        if published["head"] == recomputed["head"]:
            matched = "final"
        elif "line" not in args and published["head"] == recomputed["decide_head"]:
            matched = "decide"
        differences = [] if matched else ["head"]
        if "line" in args:
            for field, value in (("run_id", recomputed["run_id"]),
                                 ("evidence", recomputed["evidence"]["filename"]),
                                 ("sha256", recomputed["evidence"]["sha256"])):
                if published[field] != value:
                    differences.append(field)

        result.update(converg_check="MISMATCH" if differences else "MATCH", matched=matched,
                      differences=differences, published=published, recomputed=recomputed)
        if differences:
            result["failed"] = True
            result["msg"] = (
                "MISMATCH: these files are not the bytes converg anchored when it published "
                f"this witness ({', '.join(differences)} differs). Something changed the run "
                "spool or the evidence file after converg recorded them."
            )
        elif matched == "decide":
            result["msg"] = (
                "MATCH at decide: the run, seal, plan, observations and task stream up to seal "
                "are the bytes converg anchored. This head does not cover the verdict or the "
                "evidence file; check the final head for those."
            )
        else:
            result["msg"] = (
                "MATCH: the run spool and the evidence file are the bytes converg anchored. "
                "This is only as strong as the place the witness came from: use a record "
                "the controller user could not change, such as the job events."
            )
        return result
