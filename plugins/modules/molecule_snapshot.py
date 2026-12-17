# SPDX-License-Identifier: GPL-3.0-or-later
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)
"""Documentation for the Molecule example read action."""

from __future__ import annotations

DOCUMENTATION = r"""
---
module: molecule_snapshot
short_description: Check device state for the shipped Molecule examples
version_added: "0.1.1"
description:
  - This internal step reads the running configuration and serial number on IOS-XE or EOS.
  - Use the shipped examples. Their controller checks every target before allowing a write.
  - A missing snapshot means the controller must refuse the operation.
options:
  family:
    description: The type of example being checked.
    type: str
    choices: [bgp, vrf]
    required: true
  phase:
    description: The point in the example at which the device is read.
    type: str
    choices: [prepare, prepared, change, changed, cleanup, restored]
    required: true
author:
  - eparenti (@eparenti)
"""

EXAMPLES = r"""
- name: Read the device before preparing the BGP example
  converg.verify.molecule_snapshot:
    family: bgp
    phase: prepare
  no_log: true
  register: example_read
"""

RETURN = r"""
snapshot:
  description: Device and configuration hashes, resource name, platform and presence check.
  returned: on a complete read
  type: dict
refusal:
  description: The reason the controller must stop.
  returned: when the device cannot be checked safely
  type: str
"""
