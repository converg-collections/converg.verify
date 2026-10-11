# SPDX-License-Identifier: GPL-3.0-or-later
"""Typed projections of cluster API objects. No free text enters evidence."""

from __future__ import annotations

# Exact scalar types reject bool where an integer is required.
# pylint: disable=unidiomatic-typecheck
import ipaddress
import json
import re
from collections.abc import Mapping
from email.utils import parsedate_to_datetime

from ansible_collections.converg.verify.plugins.plugin_utils.packs.base import PackError

PLATFORM_NAME = "openshift"
NAMESPACE = "openshift-frr-k8s"
LABEL = "k8s.ovn.org/route-advertisements"
NAME = re.compile(r"[a-z0-9](?:[-a-z0-9.]{0,251}[a-z0-9])?")
LABEL_KEY = re.compile(r"(?:[a-zA-Z0-9.-]+/)?[a-zA-Z0-9](?:[a-zA-Z0-9_.-]{0,61}[a-zA-Z0-9])?")
LABEL_VALUE = re.compile(r"(?:[a-zA-Z0-9](?:[a-zA-Z0-9_.-]{0,61}[a-zA-Z0-9])?)?")


def name(value):
    if not isinstance(value, str) or not NAME.fullmatch(value):
        raise ValueError("invalid object name")
    return value


def integer(value):
    if type(value) is not int or value < 0:
        raise ValueError("invalid integer")
    return value


def address(value):
    if not isinstance(value, str):
        raise ValueError("invalid address")  # noqa: TRY004
    return str(ipaddress.IPv4Address(value))


def prefix(value):
    if not isinstance(value, str):
        raise ValueError("invalid prefix")  # noqa: TRY004
    return str(ipaddress.IPv4Network(value))


def labels(value):
    if not isinstance(value, Mapping) or any(
        not isinstance(k, str) or not LABEL_KEY.fullmatch(k) or not isinstance(v, str) or not LABEL_VALUE.fullmatch(v)
        for k, v in value.items()
    ):
        raise ValueError("invalid labels")
    return dict(value)


def selector(value):
    if not isinstance(value, Mapping) or set(value) - {"matchLabels", "matchExpressions"}:
        raise ValueError("invalid selector")
    result = {"matchLabels": labels(value.get("matchLabels", {})), "matchExpressions": []}
    for expression in value.get("matchExpressions", []):
        if set(expression) - {"key", "operator", "values"}:
            raise ValueError("invalid selector expression")
        key = expression["key"]
        labels({key: ""})
        op = expression["operator"]
        vals = expression.get("values", [])
        if op not in {"In", "NotIn", "Exists", "DoesNotExist"} or not isinstance(vals, (list, tuple)):
            raise ValueError("invalid selector operator")
        if (op in {"In", "NotIn"} and not vals) or (op in {"Exists", "DoesNotExist"} and vals):
            raise ValueError("invalid selector values")
        for entry in vals:
            labels({key: entry})
        result["matchExpressions"].append({"key": key, "operator": op, "values": list(vals)})
    return result


def ra_spec(spec):
    return {
        "advertisements": [v for v in spec.get("advertisements", []) if v == "PodNetwork"],
        "networkSelectors": [
            {"networkSelectionType": "DefaultNetwork"}
            for v in spec.get("networkSelectors", [])
            if v.get("networkSelectionType") == "DefaultNetwork"
        ],
        "frrConfigurationSelector": selector(spec.get("frrConfigurationSelector", {})),
        "nodeSelector": selector(spec.get("nodeSelector", {})),
        "targetVRF": name(spec["targetVRF"]) if spec.get("targetVRF") else "default",
    }


def ra(obj):
    metadata = obj["metadata"]
    condition = next((c for c in (obj.get("status") or {}).get("conditions", []) if c.get("type") == "Accepted"), {})
    return {
        "uid": metadata["uid"],
        "generation": integer(metadata["generation"]),
        "observed_generation": integer(condition["observedGeneration"]) if "observedGeneration" in condition else None,
        "accepted": condition.get("status") == "True",
        "spec": ra_spec(obj.get("spec") or {}),
    }


def frr(obj):
    metadata, spec = obj["metadata"], obj.get("spec") or {}
    annotation = (metadata.get("annotations") or {}).get(LABEL)
    if annotation is not None:
        triple = annotation.split("/")
        if len(triple) != 3:
            raise ValueError("invalid generated reference")
        annotation = [name(v) for v in triple]
    routers = []
    for router in spec.get("bgp", {}).get("routers", []):
        neighbors = []
        for neighbor in router.get("neighbors", []):
            neighbors.append(
                {
                    "address": address(neighbor["address"]),
                    "asn": integer(neighbor["asn"]),
                    "prefixes": [prefix(p) for p in neighbor.get("toAdvertise", {}).get("allowed", {}).get("prefixes", [])],
                    "receive_mode": neighbor.get("toReceive", {}).get("allowed", {}).get("mode", "filtered"),
                    "password_secret": name(neighbor["passwordSecret"]["name"])
                    if (neighbor.get("passwordSecret") or {}).get("name")
                    else None,
                }
            )
        routers.append(
            {
                "asn": integer(router["asn"]),
                "vrf": name(router["vrf"]) if router.get("vrf") else "default",
                "prefixes": [prefix(p) for p in router.get("prefixes", [])],
                "neighbors": neighbors,
            }
        )
    return {
        "uid": metadata["uid"],
        "generation": integer(metadata["generation"]),
        "labels": labels(metadata.get("labels") or {}),
        "reference": annotation,
        "node_selector": selector(spec.get("nodeSelector") or {}),
        "routers": routers,
    }


def nodestate(obj):
    status = obj.get("status") or {}
    routers, current, afi = [], None, None
    for line in status.get("runningConfig", "").splitlines():
        words = line.split()
        if words[:2] == ["router", "bgp"]:
            if len(words) not in (3, 5) or (len(words) == 5 and words[3] != "vrf"):
                raise ValueError("invalid routing context")
            current = {
                "asn": integer(int(words[2])),
                "vrf": name(words[4]) if len(words) == 5 else "default",
                "networks": [],
                "neighbors": {},
            }
            routers.append(current)
            afi = None
        elif words[:1] == ["address-family"]:
            afi = words[1:]
        elif words == ["exit-address-family"]:
            afi = None
        elif words[:1] == ["network"] and current is not None and afi == ["ipv4", "unicast"]:
            if len(words) != 2:
                raise ValueError("invalid network statement")
            current["networks"].append(prefix(words[1]))
        elif len(words) >= 3 and words[0] == "neighbor" and words[2] == "remote-as" and current is not None:
            if len(words) != 4:
                raise ValueError("invalid neighbor statement")
            current["neighbors"][address(words[1])] = integer(int(words[3]))
    return {
        "conversion_ok": status.get("lastConversionResult") == "success",
        "reload_ok": status.get("lastReloadResult") == "success",
        "routers": routers,
    }


def session(obj):
    status = obj.get("status") or {}
    states = {"Established", "Idle", "Active", "Connect", "OpenSent", "OpenConfirm"}
    return {
        "node": name(status["node"]),
        "peer": address(status["peer"]),
        "state": status.get("bgpStatus") if status.get("bgpStatus") in states else "Unknown",
    }


def node(obj):
    metadata = obj["metadata"]
    annotations = metadata.get("annotations") or {}
    primary = json.loads(annotations["k8s.ovn.org/node-primary-ifaddr"])["ipv4"]
    subnets = json.loads(annotations["k8s.ovn.org/node-subnets"]).get("default", [])
    if isinstance(subnets, str):
        subnets = [subnets]
    return {
        "labels": labels(metadata.get("labels") or {}),
        "address": str(ipaddress.IPv4Interface(primary).ip),
        "subnets": [prefix(p) for p in subnets],
    }


PROJECTORS = {"routeadvertisements": ra, "frrconfigurations": frr, "frrnodestates": nodestate, "bgpsessionstates": session, "nodes": node}


def parse(raw, kind):
    try:
        envelope = json.loads(raw)
        body = envelope["body"]
        if body.get("metadata", {}).get("continue"):
            raise ValueError("list truncated")
        items = {}
        versions = {}
        for obj in body["items"]:
            key = name(obj["metadata"]["name"])
            if key in items:
                raise ValueError("duplicate object")
            items[key] = PROJECTORS[kind](obj)
            versions[key] = integer(int(obj["metadata"]["resourceVersion"]))
        rv = body.get("metadata", {}).get("resourceVersion")
        date = envelope.get("date")
        value = {
            "items": items,
            "object_versions": versions,
            "resource_version": integer(int(rv)) if rv else None,
            "server_date": parsedate_to_datetime(date).isoformat() if date else None,
        }
        validate(value, kind)
        return value
    except Exception:  # noqa: BLE001
        raise PackError("cluster_projection_failed: invalid or incomplete API object") from None


def validate(value, kind):
    """Check exactly the projected structure; no raw fields or diagnostics are admitted."""
    if not isinstance(value, Mapping) or set(value) != {"items", "object_versions", "resource_version", "server_date"}:
        raise ValueError("invalid projected list fields")
    if value["resource_version"] is not None:
        integer(value["resource_version"])
    if value["server_date"] is not None and (
        not isinstance(value["server_date"], str)
        or not re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}[+-]\d{2}:\d{2}", value["server_date"])
    ):
        raise ValueError("invalid server date")
    if not isinstance(value["items"], Mapping) or not isinstance(value["object_versions"], Mapping):
        raise ValueError("invalid projected objects")  # noqa: TRY004
    if set(value["items"]) != set(value["object_versions"]):
        raise ValueError("invalid object versions")
    for key, item in value["items"].items():
        name(key)
        integer(value["object_versions"][key])
        validate_item(item, kind)


def shape(value, fields):
    if not isinstance(value, Mapping) or set(value) != set(fields):
        raise ValueError("invalid projected fields")


def sequence(value):
    if not isinstance(value, (list, tuple)):
        raise ValueError("invalid projected sequence")  # noqa: TRY004
    return value


def validate_item(item, kind):
    if kind == "routeadvertisements":
        from ansible_collections.converg.verify.plugins.plugin_utils.packs.openshift import UUID

        shape(item, ("uid", "generation", "observed_generation", "accepted", "spec"))
        if not isinstance(item["uid"], str) or not UUID.fullmatch(item["uid"]):
            raise ValueError("invalid object UID")
        integer(item["generation"])
        if item["observed_generation"] is not None:
            integer(item["observed_generation"])
        if type(item["accepted"]) is not bool or ra_spec(item["spec"]) != item["spec"]:
            raise ValueError("invalid advertisement projection")
    elif kind == "frrconfigurations":
        shape(item, ("uid", "generation", "labels", "reference", "node_selector", "routers"))
        from ansible_collections.converg.verify.plugins.plugin_utils.packs.openshift import UUID

        if not isinstance(item["uid"], str) or not UUID.fullmatch(item["uid"]):
            raise ValueError("invalid configuration UID")
        integer(item["generation"])
        labels(item["labels"])
        if selector(item["node_selector"]) != item["node_selector"]:
            raise ValueError("invalid node selector")
        if item["reference"] is not None:
            if len(sequence(item["reference"])) != 3:
                raise ValueError("invalid reference")
            for v in item["reference"]:
                name(v)
        for r in sequence(item["routers"]):
            shape(r, ("asn", "vrf", "prefixes", "neighbors"))
            integer(r["asn"])
            name(r["vrf"])
            for p in sequence(r["prefixes"]):
                prefix(p)
            for n in sequence(r["neighbors"]):
                shape(n, ("address", "asn", "prefixes", "receive_mode", "password_secret"))
                if n["receive_mode"] not in {"all", "filtered"}:
                    raise ValueError("invalid receive mode")
                if n["password_secret"] is not None:
                    name(n["password_secret"])
                address(n["address"])
                integer(n["asn"])
                for p in sequence(n["prefixes"]):
                    prefix(p)
    elif kind == "frrnodestates":
        shape(item, ("conversion_ok", "reload_ok", "routers"))
        if type(item["conversion_ok"]) is not bool or type(item["reload_ok"]) is not bool:
            raise ValueError("invalid reload result")
        for r in sequence(item["routers"]):
            shape(r, ("asn", "vrf", "networks", "neighbors"))
            integer(r["asn"])
            name(r["vrf"])
            for p in sequence(r["networks"]):
                prefix(p)
            if not isinstance(r["neighbors"], Mapping):
                raise ValueError("invalid running neighbors")  # noqa: TRY004
            for peer, asn in r["neighbors"].items():
                address(peer)
                integer(asn)
    elif kind == "bgpsessionstates":
        shape(item, ("node", "peer", "state"))
        name(item["node"])
        address(item["peer"])
        if item["state"] not in {"Established", "Idle", "Active", "Connect", "OpenSent", "OpenConfirm", "Unknown"}:
            raise ValueError("invalid session state")
    elif kind == "nodes":
        shape(item, ("labels", "address", "subnets"))
        labels(item["labels"])
        address(item["address"])
        for p in sequence(item["subnets"]):
            prefix(p)
