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
    changed them after converg recorded them. The task fails on MISMATCH.
  - The check is only as strong as the place the witness came from. Take it from a record
    the controller user could not change, such as the job events or a shipped log. A
    witness read from a file that the same user can write proves nothing.
  - The check does not judge the network again and does not recompute the verdict.
options:
  run_dir:
    description: The run's spool directory, named by its run id, for example C(.converg/<run id>).
    type: path
    required: true
  evidence:
    description: The evidence file the run wrote, C(converg-<run id>.json).
    type: path
    required: true
  line:
    description:
      - The published evidence line, or text such as a job's stdout that holds exactly one.
      - Give exactly one of O(line) and O(head).
    type: str
  head:
    description:
      - A published C(converg_evidence_head) value. It may be the decide-time head or the
        final head.
      - Give exactly one of O(line) and O(head).
    type: str
author:
  - eparenti (@eparenti)
notes:
  - "The evidence line format is fixed:
    C(converg evidence: run <run id> head <64 hex> evidence <file name> sha256 <64 hex>
    hardening=<nondumpable or unavailable:reason>)."
"""

EXAMPLES = r"""
# One command after the run:
#   ansible localhost -m converg.verify.check_evidence -a
#     "run_dir=.converg/<run id> evidence=converg-artifacts/converg-<run id>.json
#      line='<the evidence line from the job output>'"
- name: Check a finished run against the line stored with its job output
  converg.verify.check_evidence:
    run_dir: .converg/0123456789abcdef0123456789abcdef
    evidence: converg-artifacts/converg-0123456789abcdef0123456789abcdef.json
    line: "{{ lookup('ansible.builtin.file', 'job-stdout.txt') }}"
"""

RETURN = r"""
converg_check:
  description: MATCH or MISMATCH.
  returned: always
  type: str
matched:
  description: Which head matched, C(final) or C(decide), or null on MISMATCH.
  returned: always
  type: str
differences:
  description: The published fields that differ from the files. Empty on MATCH.
  returned: always
  type: list
  elements: str
published:
  description: The witness fields that were compared.
  returned: always
  type: dict
recomputed:
  description: The run id, both heads, the evidence file digest, every document digest
    and the task stream checkpoint, recomputed from the files.
  returned: always
  type: dict
"""
