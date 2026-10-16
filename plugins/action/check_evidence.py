# SPDX-License-Identifier: GPL-3.0-or-later
"""Compare a run's files with the witness converg published while it ran."""

from __future__ import annotations

import re
from pathlib import Path

from ansible.errors import AnsibleError
from ansible.plugins.action import ActionBase

HEAD = re.compile(r"[0-9a-f]{64}")
RUN_MODE = frozenset({"run_dir", "evidence", "line", "head"})
DIRECTORY_MODE = frozenset({"capture_dir", "artifact_dir", "line"})
REQUIRE = ("PASS", "MATCH")
SHAPES = ("converg.verify.check_evidence takes either run_dir, evidence and exactly one of "
          "line or head, or capture_dir, artifact_dir and line")


class ActionModule(ActionBase):
    TRANSFERS_FILES = False
    _requires_connection = False

    def run(self, tmp=None, task_vars=None):
        from ansible_collections.converg.verify.plugins.plugin_utils import spool

        result = super().run(tmp, task_vars)
        result["changed"] = False

        args = dict(self._task.args)
        unknown = set(args) - RUN_MODE - DIRECTORY_MODE - {"require"}
        if unknown:
            names = ", ".join(sorted(unknown))
            raise AnsibleError(f"converg.verify.check_evidence does not accept: {names}")
        require = args.pop("require", "PASS")
        if require not in REQUIRE:
            raise AnsibleError("require must be PASS or MATCH")
        directory = bool({"capture_dir", "artifact_dir"} & set(args))
        if directory:
            if "head" in args:
                raise AnsibleError("head is refused with capture_dir: a bare head does not name a run. "
                                   + SHAPES)
            if set(args) != DIRECTORY_MODE:
                raise AnsibleError(SHAPES)
            names = ("capture_dir", "artifact_dir", "line")
        else:
            if ("line" in args) == ("head" in args):
                raise AnsibleError("converg.verify.check_evidence needs exactly one of line or head. "
                                   + SHAPES)
            names = ("run_dir", "evidence")
        for name in names:
            if not isinstance(args.get(name), str) or not args[name]:
                raise AnsibleError(f"converg.verify.check_evidence needs {name}. {SHAPES}")
        if "head" in args:
            head = str(args["head"]).strip()
            if HEAD.fullmatch(head) is None:
                raise AnsibleError("head must be the 64 character converg evidence head")

        if directory:
            return self._directory(spool, result, args, require)
        return self._run_mode(spool, result, args, require)

    @staticmethod
    def _refuse(result, reason, runs=None):
        result.update(failed=True, converg_check="REFUSED", reason=reason, differences=[],
                      msg=f"REFUSED: {reason}")
        if runs is not None:
            result["runs"] = runs
        return result

    def _directory(self, spool, result, args, require):
        capture_dir = Path(args["capture_dir"])
        artifact_dir = Path(args["artifact_dir"])
        try:
            runs = spool.list_runs(capture_dir, artifact_dir)
        except spool.SpoolError as error:
            return self._refuse(result, str(error), runs=[])
        own = spool.current_run()
        own_token = own.token if own is not None else None
        listed = []
        for run in runs:
            entry = run.to_dict()
            if run.run_id == own_token:
                entry["state"] = "own_invocation"
                entry["detail"] = "this invocation's own run, left out of the check"
            listed.append(entry)
        try:
            candidate = spool.select_witnessed_run(args["line"], runs, own_token=own_token)
            published = spool.parse_evidence_line(args["line"], run_id=candidate)
        except spool.SpoolError as error:
            return self._refuse(result, str(error), runs=listed)
        result["runs"] = listed
        result["run_id"] = candidate
        return self._compare(spool, result, published, capture_dir / candidate,
                             artifact_dir / spool.evidence_file_name(candidate), True, require)

    def _run_mode(self, spool, result, args, require):
        run_dir = Path(args["run_dir"])
        if spool.TOKEN_PATTERN.fullmatch(run_dir.name) is None:
            return self._refuse(result, "the run directory must be named by its 32 character run id")
        if "line" in args:
            try:
                published = spool.parse_evidence_line(args["line"], run_id=run_dir.name)
            except spool.SpoolError as error:
                return self._refuse(result, str(error))
        else:
            published = {"head": str(args["head"]).strip()}
        return self._compare(spool, result, published, run_dir, Path(args["evidence"]),
                             "line" in args, require)

    def _compare(self, spool, result, published, run_dir, evidence, from_line, require):
        try:
            recomputed = spool.recompute_witness(run_dir, evidence)
        except spool.SpoolError as error:
            return self._refuse(result, f"converg cannot recompute the evidence head: {error}",
                                runs=result.get("runs"))

        # A line always carries the final head. A bare head may come from either
        # published result: decide's, before the verdict existed, or enforce's.
        matched = None
        if published["head"] == recomputed["head"]:
            matched = "final"
        elif not from_line and published["head"] == recomputed["decide_head"]:
            matched = "decide"
        differences = [] if matched else ["head"]
        if from_line:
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
            return result
        if matched == "decide":
            if require == "PASS":
                result["failed"] = True
                result["msg"] = ("a decide-time head does not cover the verdict; use the evidence "
                                 "line or require: MATCH")
                return result
            result["msg"] = (
                "MATCH at decide: the run, seal, plan, observations and task stream up to seal "
                "are the bytes converg anchored. This head does not cover the verdict or the "
                "evidence file; check the final head for those."
            )
            return result

        # Only a final match covers the verdict document, so only then is it reported.
        digest = recomputed["documents"].get("verdict")
        try:
            if digest is None:
                raise spool.SpoolError("the run has no verdict document")
            verdict = spool.read_witnessed(Path(run_dir) / "verdict.json", digest)
            if not isinstance(verdict, dict) or not isinstance(verdict.get("status"), str):
                raise spool.SpoolError("the verdict document has no status")
        except spool.SpoolError as error:
            return self._refuse(result, str(error), runs=result.get("runs"))
        status = verdict["status"]
        summary = verdict.get("summary", "")
        result.update(converg_result=verdict, converg_status=status, converg_summary=summary,
                      converg_failure_codes=verdict.get("failure_codes", []))
        if require == "PASS" and status != "PASS":
            result["failed"] = True
            result["msg"] = f"converg {status}: {summary}"
            return result
        result["msg"] = (
            f"MATCH: the run spool and the evidence file are the bytes converg anchored. "
            f"The run's verdict is {status}. This is only as strong as the place the witness "
            "came from: use a record the controller user could not change, such as the job events."
        )
        return result
