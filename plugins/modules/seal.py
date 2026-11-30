# SPDX-License-Identifier: GPL-3.0-or-later
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)
"""Documentation shim for the controller-side seal action plugin."""

from __future__ import annotations

DOCUMENTATION = r"""
---
module: seal
short_description: Seal the converg capture and plan the observation
version_added: "0.1.0"
description:
  - This module is one step of the C(converg.verify.run) role, which runs
    C(converg.verify.seal), C(converg.verify.observe), C(converg.verify.decide) and
    C(converg.verify.enforce) in that order. Use the role. Do not call this module on
    its own.
  - Reads the captured tasks for this run, classifies them, compiles intent,
    derives obligations, and stores one immutable observation plan.
  - Stores the sampling policy in the digested plan.
  - This module runs entirely on the controller and never contacts a device.
options:
  preservation:
    type: bool
    default: true
    description:
      - Enable bounded observed preservation. Stored in the sealed plan.
author:
  - eparenti (@eparenti)
"""

EXAMPLES = r"""
- name: Seal the capture
  converg.verify.seal:
"""

RETURN = r"""
converg_devices:
  description: The devices the change affected.
  returned: always
  type: list
  elements: str
converg_plan_digest:
  description: Digest of the stored observation plan and sampling policy.
  returned: always
  type: str
converg_task_count:
  description: Number of task records in the capture.
  returned: always
  type: int
"""
