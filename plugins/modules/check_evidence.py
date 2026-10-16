# SPDX-License-Identifier: GPL-3.0-or-later
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)
"""Documentation shim for the controller-side evidence check action."""

from __future__ import annotations

DOCUMENTATION = r"""
---
module: check_evidence
short_description: Check a finished run's files against its published evidence witness
version_added: "0.1.0"
description:
  - After a run, recomputes the evidence heads from the run spool and the evidence file
    and compares them with a witness converg published while the run was in progress.
  - The witness is either the evidence line that C(converg.verify.enforce) prints, or a
    C(converg_evidence_head) value from the stored result of the decide or enforce task.
  - MATCH means the files are the bytes the controller anchored. MISMATCH means something
    changed them after converg recorded them. REFUSED means the check could not choose or
    read a run, and names the reason. The task fails on MISMATCH and on REFUSED.
  - By default the task also fails unless the checked run's own verdict is PASS. Set
    O(require=MATCH) to check the files only and report the verdict, for an audit.
  - There are two ways to name the run. Run mode takes O(run_dir), O(evidence), and one of
    O(line) or O(head). Directory mode takes O(capture_dir), O(artifact_dir) and O(line),
    and checks the run the last evidence line in O(line) names.
  - The check is only as strong as the place the witness came from. Take it from a record
    the controller user could not change, such as the job events or a shipped log. A
    witness read from a file that the same user can write catches an edit to the evidence
    or the spool alone, not an edit that also rewrites the line.
  - The check does not judge the network again and does not recompute the verdict.
options:
  run_dir:
    description:
      - Run mode. The run's spool directory, named by its run id, for example
        C(.converg/<run id>).
      - A directory whose name is not a run id is refused before any file is read.
    type: path
  evidence:
    description: Run mode. The evidence file the run wrote, C(converg-<run id>.json).
    type: path
  capture_dir:
    description:
      - Directory mode. The capture callback's base directory that holds the run spools,
        for example C(.converg).
    type: path
  artifact_dir:
    description:
      - Directory mode. The directory the verification role wrote the evidence files to,
        its C(converg_artifact_dir), for example C(converg-artifacts).
    type: path
  line:
    description:
      - Text that holds the published evidence line, such as a job's stdout or a job log.
      - In run mode, the line whose run id is the name of O(run_dir) is used and lines for
        other runs are ignored. Exactly one line must name that run.
      - In directory mode, every evidence line is read and the last one names the run to
        check. A run id that appears on two lines is refused.
      - In run mode give exactly one of O(line) and O(head). Directory mode needs O(line).
    type: str
  head:
    description:
      - Run mode only. A published C(converg_evidence_head) value. It may be the decide-time
        head or the final head.
      - A decide-time head does not cover the verdict, so it needs O(require=MATCH).
    type: str
  require:
    description:
      - "C(PASS) fails the task unless the files match a final witness and the run's verdict
        is PASS. A FAIL verdict fails the task with C(converg FAIL: <summary>)."
      - C(MATCH) fails the task only on MISMATCH or REFUSED and reports the verdict. Use it
        to audit a run whatever its verdict.
    type: str
    choices: [PASS, MATCH]
    default: PASS
author:
  - eparenti (@eparenti)
notes:
  - "The evidence line format is fixed:
    C(converg evidence: run <run id> head <64 hex> evidence <file name> sha256 <64 hex>
    hardening=<nondumpable or unavailable:reason>)."
  - "Directory mode checks the last witnessed run. The run named by the last evidence line
    must be under O(capture_dir) and completed: it has a verdict and an evidence file in
    O(artifact_dir). Every other run must have opened before it, by the C(opened_at) time
    the controller wrote when the run opened. A newer run that did not reach a verdict is
    refused, and so is a newer completed run that has no line in the witness text. A run
    that cannot be ordered, with no C(opened_at) or the same one, is refused. Older runs
    are ignored whatever their state."
  - "Directory mode leaves out one run: the run this invocation opened itself, when the
    capture callback is enabled for the check. It is listed in RV(runs) as
    C(own_invocation). Keep the playbook that runs the check out of the capture scope."
  - "C(converg_result) and the other verdict values are returned only on a final match,
    because only the final head covers the verdict document."
"""

EXAMPLES = r"""
# Molecule verify: check the newest witnessed converge run and require PASS.
- name: Check the converge run's evidence and require PASS
  hosts: localhost
  connection: local
  gather_facts: false
  vars:
    scenario_dir: "{{ lookup('ansible.builtin.env', 'MOLECULE_SCENARIO_DIRECTORY') }}"
  tasks:
    - name: Check the newest completed converg run against the job log
      converg.verify.check_evidence:
        capture_dir: "{{ scenario_dir }}/.converg"
        artifact_dir: "{{ scenario_dir }}/converg-artifacts"
        line: "{{ lookup('ansible.builtin.file', scenario_dir ~ '/ansible-job.log') }}"

# Audit one run against the line stored with its job output, whatever its verdict:
#   ansible localhost -m converg.verify.check_evidence -a
#     "run_dir=.converg/<run id> evidence=converg-artifacts/converg-<run id>.json
#      line='<the evidence line from the job output>' require=MATCH"
- name: Audit a finished run against the line stored with its job output
  converg.verify.check_evidence:
    run_dir: .converg/0123456789abcdef0123456789abcdef
    evidence: converg-artifacts/converg-0123456789abcdef0123456789abcdef.json
    line: "{{ lookup('ansible.builtin.file', 'job-stdout.txt') }}"
    require: MATCH
"""

RETURN = r"""
converg_check:
  description: MATCH, MISMATCH or REFUSED.
  returned: always
  type: str
matched:
  description: Which head matched, C(final) or C(decide), or null on MISMATCH.
  returned: when the files were compared
  type: str
differences:
  description: The published fields that differ from the files. Empty on MATCH and on REFUSED.
  returned: always
  type: list
  elements: str
reason:
  description: Why the check refused to compare, for example a newer run that did not reach a verdict.
  returned: on REFUSED
  type: str
published:
  description: The witness fields that were compared.
  returned: when the files were compared
  type: dict
recomputed:
  description: The run id, both heads, the evidence file digest, every document digest
    and the task stream checkpoint, recomputed from the files.
  returned: when the files were compared
  type: dict
run_id:
  description: The run directory mode chose from the witness text.
  returned: in directory mode, when a run was chosen
  type: str
runs:
  description: Every run under O(capture_dir), with its C(run_id), C(state)
    (C(completed), C(missing_verdict), C(capture_failed), C(incomplete) or
    C(own_invocation)), C(opened_at) and C(detail).
  returned: in directory mode
  type: list
  elements: dict
converg_result:
  description: The checked run's verdict document, the same shape the verification role
    publishes as C(converg_result).
  returned: on a final MATCH
  type: dict
converg_status:
  description: The checked run's verdict status, PASS or FAIL.
  returned: on a final MATCH
  type: str
converg_summary:
  description: The checked run's verdict summary.
  returned: on a final MATCH
  type: str
converg_failure_codes:
  description: The checked run's failure codes.
  returned: on a final MATCH
  type: list
  elements: str
"""
