# SPDX-License-Identifier: GPL-3.0-or-later
"""Read the lab state without returning device configuration or a serial number."""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re

from ansible import constants
from ansible.plugins.action import ActionBase
from ansible.utils.display import Display

IOS = "cisco.ios.ios"
READERS = {"cisco.ios.ios": "cisco.ios.ios_facts", "arista.eos.eos": "arista.eos.eos_facts"}


class Refusal(Exception):
    """A diagnostic containing no device response."""


def require(ok, message):
    if not ok:
        raise Refusal(message)


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()


def configuration(facts, host):
    # Ignore the variable command and timestamp headers. Include unrelated
    # configuration in the comparison so a new dependency blocks cleanup.
    data = facts.get("ansible_net_config")
    require(isinstance(data, str) and data.strip(), f"{host} has no configuration read")
    lines = data.strip().splitlines()
    start = next((i for i, line in enumerate(lines) if line.startswith(("version ", "! device: "))), None)
    require(start is not None and lines[-1] == "end" and lines.count("end") == 1
            and not any(line.lstrip().startswith(("%", "--More--")) for line in lines),
            f"{host} returned an incomplete configuration")
    return [line.rstrip() for line in lines[start:] if line.strip() not in ("", "!")]


def read_state(host, variables, facts, family):
    platform = variables["ansible_network_os"]
    vendor = "ios" if platform == IOS else "eos"
    if family == "bgp":
        local, remote = str(variables["bgp_local_as"]), str(variables["bgp_peer_as"])
        peer = str(ipaddress.IPv4Address(variables["bgp_peer_address"]))
        require(peer == variables["bgp_peer_address"] and local.isdecimal() and remote.isdecimal(),
                f"{host} has invalid neighbor settings")
        resource = f"{host} neighbor {peer}"
        settings = [local, remote, peer]
    else:
        vrf, loop = variables["vrf_name"], variables["vrf_loopback"]
        require(re.fullmatch(r"[A-Za-z0-9_-]+", vrf) and re.fullmatch(r"Loopback(?:0|[1-9][0-9]*)", loop),
                f"{host} has invalid VRF or loopback settings")
        resource = f"{host} VRF {vrf} and {loop}"
        settings = {key: variables.get(key) for key in (
            "vrf_name", "vrf_loopback", "vrf_rd", "vrf_loopback_address", "vrf_rt_export", "vrf_rt_import"
        )}
    config = configuration(facts, resource)
    serial = facts.get("ansible_net_serialnum")
    require(isinstance(serial, str) and serial.strip(), f"{resource} has no device identifier")
    endpoint = [platform, variables["ansible_host"], str(variables.get("ansible_port", 22)), serial]
    if family == "bgp":
        processes = [line for line in config if line.startswith("router bgp ")]
        require(processes == ["router bgp " + local], f"{resource} needs the expected BGP process")
        exists = any(peer in line.split() for line in config)
    else:
        words = {word.casefold() for line in config for word in line.split()}
        exists = vrf.casefold() in words or loop.casefold() in words
    return {"name": resource, "identity": digest([endpoint, settings]),
            "config": config, "exists": exists, "vendor": vendor}


def drop_block(lines, header, allowed, required):
    """Remove a single example block only if every line is accounted for."""
    require(lines.count(header) == 1, "missing or ambiguous example block")
    start = end = lines.index(header)
    end += 1
    while end < len(lines) and lines[end][0].isspace():
        end += 1
    children = [s.strip() for s in lines[start + 1:end]]
    require(required <= set(children) <= allowed and len(set(children)) == len(children),
            "unexpected configuration in the example block")
    del lines[start:end]


def without_change(row, variables, owned):
    lines = row["config"].copy()
    ios = row["vendor"] == "ios"
    if owned == "neighbor":
        peer = variables["bgp_peer_address"]
        expected = f"neighbor {peer} remote-as {variables['bgp_peer_as']}"
        matches = [s for s in lines if s.strip() == expected]
        require(len(matches) == 1, "expected neighbor was not confirmed")
        lines.remove(matches[0])
    else:
        loop = "interface " + variables["vrf_loopback"]
        description = "description converg example loopback"
        allowed = {description}
        if ios and owned == "loopback":
            allowed.add("no ip address")
        if owned == "vrf":
            vrf = variables["vrf_name"]
            header = ("vrf definition " if ios else "vrf instance ") + vrf
            rd = "rd " + str(variables["vrf_rd"])
            children = {rd}
            if ios:
                children.update({"address-family ipv4", "exit-address-family",
                                 "route-target export " + str(variables["vrf_rt_export"]),
                                 "route-target import " + str(variables["vrf_rt_import"])})
            drop_block(lines, header, children, {rd})
            address = ipaddress.IPv4Interface(variables["vrf_loopback_address"])
            allowed.add(("vrf forwarding " if ios else "vrf ") + vrf)
            allowed.add("ip address " + (f"{address.ip} {address.netmask}" if ios else str(address)))
        drop_block(lines, loop, allowed, {description})
    return digest(lines)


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
