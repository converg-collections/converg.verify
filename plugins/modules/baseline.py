# SPDX-License-Identifier: GPL-3.0-or-later
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)
"""Documentation shim for the controller-side baseline action plugin."""

from __future__ import annotations

DOCUMENTATION = r"""
---
module: baseline
short_description: Read one device before the first change
version_added: "0.1.0"
description:
  - Runs the read-only commands declared by the device's platform pack.
  - Uses the persistent connection selected by delegation to the device.
  - Run the baseline role as an opening play before any mutating task.
  - Records normalized observations without deciding the verdict.
options: {}
author:
  - eparenti (@eparenti)
"""

EXAMPLES = r"""
- name: Read each device before the change
  converg.verify.baseline:
  delegate_to: "{{ inventory_hostname }}"
"""

RETURN = r"""
converg_baseline:
  description: The delegated device that was read.
  returned: success
  type: str
"""
