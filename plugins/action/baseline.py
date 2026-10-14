# SPDX-License-Identifier: GPL-3.0-or-later
"""Read one device through its delegated persistent connection."""

from __future__ import annotations

import socket

from ansible.errors import AnsibleError
from ansible.module_utils.common.text.converters import to_text
from ansible.module_utils.connection import Connection
from ansible.module_utils.connection import ConnectionError as ModuleConnectionError
from ansible.plugins.action import ActionBase


def _read(socket_path: str, command: str, timeout: float) -> str:
    """Run one cliconf read with a bounded controller-side socket wait."""
    previous_timeout = socket.getdefaulttimeout()
    socket.setdefaulttimeout(timeout)
    try:
        try:
            output = Connection(socket_path).get(command=command)
        except (ModuleConnectionError, AnsibleError) as error:
            raise RuntimeError(to_text(error)) from error
    finally:
        socket.setdefaulttimeout(previous_timeout)
    return to_text(output, errors="surrogate_or_strict") if output is not None else ""


class ActionModule(ActionBase):
    TRANSFERS_FILES = False
    _supports_check_mode = True
    _supports_async = False

    def run(self, tmp=None, task_vars=None):
        from ansible_collections.converg.verify.plugins.plugin_utils import (
            packs,
            planning,
            spool,
        )

        del tmp
        result = super().run(task_vars=task_vars)
        result.pop("invocation", None)
        result["changed"] = False

        if self._task.args:
            return {
                **result,
                "failed": True,
                "msg": (
                    "converg.verify.baseline takes no policy arguments; place its play "
                    "before the first change"
                ),
            }

        device = str(self._task.delegate_to or "").strip()
        if not device:
            return {
                **result,
                "failed": True,
                "msg": "converg.verify.baseline must be delegated to a device",
            }

        try:
            run = spool.require_run()
            spool.verify_stream(run, prefix=True)
            variables = task_vars or {}
            hosts = dict(variables.get("hostvars") or {})
            hosts.setdefault(device, variables)
            platform = planning.network_hosts(hosts).get(device)
            pack = packs.for_platform(platform)
            if pack is None:
                raise AnsibleError(f"converg has no declared platform for {device}")
        except spool.SpoolError as error:
            raise AnsibleError(str(error)) from error

        if pack.declaration.transport == "cliconf":
            socket_path = getattr(self._connection, "socket_path", None)
            if not socket_path:
                return {**result, "failed": True, "msg": f"no persistent connection socket for {device}"}

            def reader(command: str, timeout: float) -> str:
                return _read(socket_path, command, timeout)
        elif pack.declaration.transport == "kubernetes":
            from ansible_collections.converg.verify.plugins.plugin_utils.bindings.api_reader import (
                Reader,
            )

            variables = ((task_vars or {}).get("hostvars") or {}).get(device, {})
            reader = Reader(variables)
            result["converg_credentials"] = reader.credential
        else:
            return {**result, "failed": True, "msg": "unsupported platform transport"}

        from ansible_collections.converg.verify.plugins.plugin_utils import baseline

        document = baseline.collect(device, platform, reader)
        try:
            written = spool.write_document(run, baseline.document_name(device), document)
        except spool.SpoolError as error:
            raise AnsibleError(str(error)) from error
        result["converg_anchors"] = {written.path.stem: written.sha256}
        result["converg_baseline"] = device
        return result
