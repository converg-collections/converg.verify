# SPDX-License-Identifier: GPL-3.0-or-later
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)
"""Documentation shim for the controller-side decide action."""

from __future__ import annotations

DOCUMENTATION = r"""
---
module: decide
short_description: Reconcile observations and publish the converg result
version_added: "0.1.0"
description:
  - This module is one step of the C(converg.verify.run) role, which runs
    C(converg.verify.seal), C(converg.verify.observe), C(converg.verify.decide) and
    C(converg.verify.enforce) in that order. Use the role. Do not call this module on
    its own.
  - Reconciles stored device observations against the sealed plan.
  - Writes normalized evidence and publishes the result without failing the task.
  - Keeps intent counts and preservation findings separate. PASS always carries its proven scope.
options:
  artifact_dir:
    description: Directory in which to write the evidence file.
    type: path
author:
  - eparenti (@eparenti)
"""

EXAMPLES = r"""
- name: Decide and publish the result
  converg.verify.decide:
    artifact_dir: ./converg-artifacts
"""

RETURN = r"""
converg_result:
  description: The complete public converg result.
  returned: always
  type: dict
converg_evidence_head:
  description: The evidence head at decide, over the run, seal, plan and observation
    documents and the task stream as of seal. Check it later with
    M(converg.verify.check_evidence).
  returned: when the capture callback holds an evidence ledger for this run
  type: str
"""
