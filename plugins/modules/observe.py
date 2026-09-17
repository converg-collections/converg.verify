# SPDX-License-Identifier: GPL-3.0-or-later
"""Documentation shim for the controller-side observe action plugin."""

from __future__ import annotations

DOCUMENTATION = r"""
---
module: observe
short_description: Read one device for the sealed converg observation plan
version_added: "0.1.0"
description:
  - Runs the read-only commands declared by the device's platform pack.
  - Uses the persistent connection selected by delegation to the device.
  - Uses the sampling policy stored in the sealed plan.
  - Records normalized observations without deciding the verdict.
options: {}
author:
  - eparenti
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
converg_samples:
  description: Consecutive healthy samples actually obtained.
  returned: success
  type: int
"""


def main():
    raise SystemExit(
        "converg.verify.observe runs as an action plugin on the controller and cannot "
        "be executed as a module."
    )


if __name__ == "__main__":
    main()
