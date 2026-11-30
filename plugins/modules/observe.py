# SPDX-License-Identifier: GPL-3.0-or-later
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)
"""Documentation shim for the controller-side observe action plugin."""

from __future__ import annotations

DOCUMENTATION = r"""
---
module: observe
short_description: Read one device for the sealed converg observation plan
version_added: "0.1.0"
description:
  - This module is one step of the C(converg.verify.run) role, which runs
    C(converg.verify.seal), C(converg.verify.observe), C(converg.verify.decide) and
    C(converg.verify.enforce) in that order. Use the role. Do not call this module on
    its own.
  - Runs the read-only commands declared by the device's platform pack.
  - Uses the persistent connection selected by delegation to the device.
  - Uses the sampling policy stored in the sealed plan.
  - Records normalized observations without deciding the verdict.
options: {}
author:
  - eparenti (@eparenti)
"""

EXAMPLES = r"""
- name: Observe each affected device
  converg.verify.observe:
  delegate_to: "{{ item }}"
  loop: "{{ converg_plan.converg_devices }}"
"""

RETURN = r"""
converg_observed:
  description: The delegated device that was read.
  returned: success
  type: str
converg_rounds:
  description: Complete device read rounds retained.
  returned: success
  type: int
"""
