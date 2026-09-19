# SPDX-License-Identifier: GPL-3.0-or-later
"""Documentation shim for the controller-side decide action."""

from __future__ import annotations

DOCUMENTATION = r"""
---
module: decide
short_description: Reconcile observations and publish the converg result
version_added: "0.1.0"
description:
  - Reconciles stored device observations against the sealed plan.
  - Writes normalized evidence and publishes the result without failing the task.
  - Keeps intent counts and preservation findings separate. PASS always carries its proven scope.
options:
  artifact_dir:
    description: Directory in which to write the evidence file.
    type: path
author:
  - eparenti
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
"""


def main():
    raise SystemExit(
        "converg.verify.decide runs as an action plugin on the controller and cannot "
        "be executed as a module."
    )


if __name__ == "__main__":
    main()
