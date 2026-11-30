# SPDX-License-Identifier: GPL-3.0-or-later
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)
"""Documentation shim for the controller-side enforce action."""

from __future__ import annotations

DOCUMENTATION = r"""
---
module: enforce
short_description: Enforce the verdict stored by converg
version_added: "0.1.0"
description:
  - This module is one step of the C(converg.verify.run) role, which runs
    C(converg.verify.seal), C(converg.verify.observe), C(converg.verify.decide) and
    C(converg.verify.enforce) in that order. Use the role. Do not call this module on
    its own.
  - Reads only the verdict stored in the private run spool.
  - In enforce mode, accepts scoped PASS with valid preservation policy evidence.
  - REFUTED preservation and failed intent both fail enforcement.
  - Before it judges, prints one evidence line with the final evidence head, the evidence
    file's digest, and whether the controller process is protected from same-user reads.
    The line is printed on PASS, on FAIL, and when stored evidence is refused.
  - "The line format is fixed:
    C(converg evidence: run <run id> head <64 hex> evidence <file name> sha256 <64 hex>
    hardening=<nondumpable or unavailable:reason>)."
options:
  mode:
    description: Whether a failed verdict fails the play or is reported for audit only.
    type: str
    choices: [enforce, audit]
    default: enforce
author:
  - eparenti (@eparenti)
"""

EXAMPLES = r"""
- name: Fail unless the stored verdict passed
  converg.verify.enforce:
    mode: enforce
"""

RETURN = r"""
converg_status:
  description: Status read from the stored verdict.
  returned: always
  type: str
converg_evidence_head:
  description: The final evidence head over every anchored document, the evidence file,
    and the task stream as of seal. Check it later with M(converg.verify.check_evidence).
  returned: when the task does not fail
  type: str
converg_anchors:
  description: The digest the controller anchored for each document and the evidence file.
  returned: when the task does not fail
  type: dict
converg_task_checkpoint:
  description: The task record count at seal and the digest of those records.
  returned: when the task does not fail
  type: dict
converg_hardening:
  description: C(nondumpable), or C(unavailable) with a reason.
  returned: when the task does not fail
  type: str
"""
