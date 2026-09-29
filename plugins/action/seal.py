# SPDX-License-Identifier: GPL-3.0-or-later
"""Seal the capture and store its immutable observation plan."""

from __future__ import annotations

from ansible.errors import AnsibleError
from ansible.plugins.action import ActionBase


class ActionModule(ActionBase):
    TRANSFERS_FILES = False
    _requires_connection = False

    def run(self, tmp=None, task_vars=None):
        from ansible_collections.converg.verify.plugins.plugin_utils import (
            planning,
            spool,
        )

        result = super().run(tmp, task_vars)
        result["changed"] = False

        unknown = set(self._task.args) - {"preservation"}
        if unknown:
            raise AnsibleError("converg.verify.seal only accepts preservation")
        enabled = self._task.args.get("preservation", True)
        if type(enabled) is not bool:
            raise AnsibleError("preservation must be a boolean")

        try:
            run = spool.current_run()
            if run is None:
                run = spool.require_run()
            written = {}
            plan, task_count = planning.seal_capture(
                run,
                (task_vars or {}).get("hostvars", {}),
                preservation_enabled=enabled,
                written=written,
            )
        except spool.SpoolError as error:
            raise AnsibleError(str(error)) from error
        except Exception as error:  # noqa: BLE001
            raise AnsibleError(
                f"INTEGRITY_FAILED: converg could not seal the capture: {type(error).__name__}"
            ) from None

        result["converg_anchors"] = written
        result["converg_devices"] = plan.devices
        result["converg_plan_digest"] = plan.digest()
        result["converg_task_count"] = task_count
        return result
