# SPDX-License-Identifier: GPL-3.0-or-later
"""Documentation shim for the controller-side enforce action."""

from __future__ import annotations

DOCUMENTATION = r"""
---
module: enforce
short_description: Enforce the verdict stored by converg
version_added: "0.1.0"
description:
  - Reads only the verdict stored in the private run spool.
  - In enforce mode, accepts scoped PASS with valid preservation policy evidence.
  - REFUTED preservation and failed intent both fail enforcement.
options:
  mode:
    description: Whether a failed verdict fails the play or is reported for audit only.
    type: str
    choices: [enforce, audit]
    default: enforce
author:
  - eparenti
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
"""


def main():
    raise SystemExit(
        "converg.verify.enforce runs as an action plugin on the controller and cannot "
        "be executed as a module."
    )


if __name__ == "__main__":
    main()
