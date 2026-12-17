# SPDX-License-Identifier: GPL-3.0-or-later
"""Read the lab state without returning device configuration or a serial number."""
from __future__ import annotations

import os

from ansible import constants
from ansible.plugins.action import ActionBase
from ansible.utils.display import Display
from ansible_collections.converg.verify.plugins.plugin_utils.packs.molecule import (
    READERS,
    Refusal,
    digest,
    read_state,
    require,
    without_change,
)


def unsafe_logging(connection, variables):
    # The network action logs its own result before returning it at level 5.
    display = Display()
    if constants.DEFAULT_DEBUG or max(display.verbosity, display.log_verbosity) >= 5:
        return True
    if connection.has_option("persistent_log_messages") and connection.get_option("persistent_log_messages"):
        return True
    settings = (os.getenv("ANSIBLE_PERSISTENT_LOG_MESSAGES", "false"),
                variables.get("ansible_persistent_log_messages", False))
    return any(str(value).lower() not in ("0", "false", "no", "off") for value in settings)


def check_ssh(connection, context, variables, host):
    # Only the offline fixtures use a local or recorded device.
    if connection.transport in ("local", "capture_replay"):
        return
    require(connection.transport == "ansible.netcommon.network_cli",
            f"use network_cli with SSH for {host}")
    # Ansible passes the merged options to a separate connection process.
    # The Paramiko defaults in netcommon 8.6.0 can overwrite host_key_auto_add.
    options = connection.get_options()
    overrides = ("proxy_command", "ssh_args", "ssh_common_args", "ssh_extra_args", "config_file")
    require(options.get("ssh_type") == connection.ssh_type == "libssh"
            and not any(options.get(key) for key in overrides)
            and options.get("host_key_checking") is True
            and options.get("host_key_auto_add") is False
            and options.get("remote_addr") == variables["ansible_host"]
            and int(context.port or 22) == int(variables.get("ansible_port", 22)),
            f"check the libssh transport, SSH host key settings and inventory address for {host}")


class ActionModule(ActionBase):
    """Only the example controller decides whether the entire set is safe."""

    def _read(self, variables):
        task = self._task.copy()
        task.action = READERS[variables["ansible_network_os"]]
        task.args = {"gather_subset": ["config"]}
        reader = self._shared_loader_obj.action_loader.get(
            task.action, task=task, connection=self._connection,
            play_context=self._play_context, loader=self._loader,
            templar=self._templar, shared_loader_obj=self._shared_loader_obj,
        )
        # A vendor exception or failure message can include the entire configuration.
        try:
            result = reader.run(task_vars=variables)
        except Exception:  # noqa: BLE001
            return {}
        if any(result.get(key) for key in ("failed", "unreachable", "skipped", "exception", "rc")):
            return {}
        return result.get("ansible_facts", {})

    def run(self, tmp=None, task_vars=None):
        host = task_vars["inventory_hostname"]
        try:
            require(not unsafe_logging(self._connection, task_vars),
                    f"disable debug, verbose or persistent logging for {host}")
            check_ssh(self._connection, self._play_context, task_vars, host)
            family, phase = self._task.args["family"], self._task.args["phase"]
            require(family in ("bgp", "vrf"), "unknown example family")
            row = read_state(host, task_vars, self._read(task_vars), family)
            if phase in ("prepared", "changed"):
                owned = "loopback" if phase == "prepared" else ("neighbor" if family == "bgp" else "vrf")
                row["without_change"] = without_change(row, task_vars, owned)
            row["current"] = digest(row.pop("config"))
            return {"changed": False, "snapshot": row}
        except Refusal as exc:
            reason = str(exc)
        except Exception:  # noqa: BLE001
            # A loader or parser error may include untrusted device data.
            reason = f"missing or invalid data for {host}"
        # Defer the refusal to the controller so that it can report a safe
        # message even on Ansible versions that hide all no_log diagnostics.
        return {"changed": False, "refusal": reason}
