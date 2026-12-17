# SPDX-License-Identifier: GPL-3.0-or-later
"""Compare the device configuration before and after a shipped Molecule example."""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re

from ansible_collections.converg.verify.plugins.plugin_utils.packs import eos, ios

READERS = {ios.PLATFORM.platform: ios.FACTS, eos.PLATFORM.platform: eos.FACTS}
VENDORS = {ios.PLATFORM.platform: "ios", eos.PLATFORM.platform: "eos"}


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
    vendor = VENDORS[platform]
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
    address = variables["ansible_host"]
    port = str(variables.get("ansible_port", 22))
    endpoint = [platform, address, port, serial]
    if family == "bgp":
        processes = [line for line in config if line.startswith("router bgp ")]
        require(processes == ["router bgp " + local], f"{resource} needs the expected BGP process")
        exists = any(peer in line.split() for line in config)
    else:
        words = {word.casefold() for line in config for word in line.split()}
        exists = vrf.casefold() in words or loop.casefold() in words
    return {"name": resource, "identity": digest([endpoint, settings]),
            "endpoint": digest([address.casefold().rstrip("."), int(port)]),
            "device": digest(serial.strip()),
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
    is_ios = row["vendor"] == "ios"
    if owned == "neighbor":
        peer = variables["bgp_peer_address"]
        expected = f"neighbor {peer} remote-as {variables['bgp_peer_as']}"
        matches = [s for s in lines if s.strip() == expected]
        require(len(matches) == 1, "expected neighbor was not confirmed")
        index = lines.index(matches[0])
        del lines[index]
        # IOS-XE can create the IPv4 family when adding its first neighbor.
        # Accept only the complete block for this peer, with no other settings.
        activation = [" address-family ipv4", f"  neighbor {peer} activate", " exit-address-family"]
        if is_ios and lines[index:index + len(activation)] == activation:
            del lines[index:index + len(activation)]
    else:
        loop = "interface " + variables["vrf_loopback"]
        description = "description converg example loopback"
        allowed = {description}
        if is_ios and owned == "loopback":
            allowed.add("no ip address")
        if owned == "vrf":
            vrf = variables["vrf_name"]
            header = ("vrf definition " if is_ios else "vrf instance ") + vrf
            rd = "rd " + str(variables["vrf_rd"])
            children = {rd}
            if is_ios:
                children.update({"address-family ipv4", "exit-address-family",
                                 "route-target export " + str(variables["vrf_rt_export"]),
                                 "route-target import " + str(variables["vrf_rt_import"])})
            drop_block(lines, header, children, {rd})
            # EOS adds this top-level default when it creates a VRF.
            # Removing the new VRF also removes that exact line.
            disabled = f"no ip routing vrf {vrf}"
            if not is_ios and disabled in lines:
                lines.remove(disabled)
            address = ipaddress.IPv4Interface(variables["vrf_loopback_address"])
            allowed.add(("vrf forwarding " if is_ios else "vrf ") + vrf)
            allowed.add("ip address " + (f"{address.ip} {address.netmask}" if is_ios else str(address)))
        drop_block(lines, loop, allowed, {description})
    return digest(lines)
