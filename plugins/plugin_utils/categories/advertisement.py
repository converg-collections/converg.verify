# SPDX-License-Identifier: GPL-3.0-or-later
"""Cluster configuration and per-node advertisement realization."""

from __future__ import annotations

# Exact scalar types reject bool where an integer is required.
# pylint: disable=unidiomatic-typecheck
import hashlib
from collections.abc import Mapping
from dataclasses import replace
from uuid import UUID

from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
from ansible_collections.converg.verify.plugins.plugin_utils.packs import cluster_projection as p
from ansible_collections.converg.verify.plugins.plugin_utils.records import Obligation, _plain

CELL = c.Cell.from_dict({"vrf": "default", "afi": "ipv4", "safi": "unicast"})
READ_NAMES = ("routeadvertisements", "frrconfigurations", "frrnodestates", "bgpsessionstates", "nodes")
READS = tuple("advertisement." + name for name in READ_NAMES)
REALIZED = "advertisement.realized"
CONFIGURED = "advertisement.configured"


def key_domain(value):
    if not isinstance(value, str):
        return False
    try:
        if " from " in value:
            prefix, rest = value.split(" from ")
            speaker, receiver = rest.split(" to ")
            return p.prefix(prefix) == prefix and p.address(speaker) == speaker and p.address(receiver) == receiver
        return all(p.name(part) == part for part in value.split("/")) and value.count("/") <= 1
    except (ValueError, TypeError):
        return False


def selects(selector, labels):
    for key, value in selector["matchLabels"].items():
        if labels.get(key) != value:
            return False
    for item in selector["matchExpressions"]:
        key, op, values = item["key"], item["operator"], item["values"]
        if op == "In" and (key not in labels or labels[key] not in values):
            return False
        if op == "NotIn" and key in labels and labels[key] in values:
            return False
        if op == "Exists" and key not in labels:
            return False
        if op == "DoesNotExist" and key in labels:
            return False
    return True


def uid_domain(value):
    try:
        return isinstance(value, str) and str(UUID(value)) == value
    except (ValueError, AttributeError):
        return False


def _mapping(value):
    return isinstance(value, Mapping)


def _sequence(value):
    return isinstance(value, (tuple, list))


ATTRIBUTES = (
    c.Attribute("present", c.Kind.PRESENCE, lambda v: type(v) is bool, "boolean"),
    c.Attribute("uid", c.Kind.SCALAR, uid_domain, "object UID"),
    c.Attribute("generation", c.Kind.SCALAR, lambda v: type(v) is int and v >= 0, "generation"),
    c.Attribute("record_kind", c.Kind.SCALAR, lambda v: v in {"routeadvertisements", "frrconfiguration"}, "resource kind"),
    c.Attribute("advertisements", c.Kind.SET, lambda v: isinstance(v, (tuple, list, frozenset)), "advertisement types"),
    c.Attribute("network_selectors", c.Kind.SEQUENCE, _sequence, "network selectors"),
    c.Attribute("frr_configuration_selector", c.Kind.MAP, _mapping, "FRR configuration selector"),
    c.Attribute("node_selector", c.Kind.MAP, _mapping, "node selector"),
    c.Attribute("routers", c.Kind.SEQUENCE, _sequence, "router configurations"),
)
ATTRIBUTES = tuple(
    replace(
        attribute,
        defaults=(
            c.DefaultFill(
                p.PLATFORM_NAME,
                frozenset() if attribute.kind is c.Kind.SET else () if attribute.kind is c.Kind.SEQUENCE else {},
                "this resource shape has no value for the other resource kind",
            ),
        ),
    )
    if attribute.kind in {c.Kind.SET, c.Kind.SEQUENCE, c.Kind.MAP}
    else attribute
    for attribute in ATTRIBUTES
)
FIELDS = (
    c.FactField("key", c.Role.KEY, key_domain),
    c.FactField("present", c.Role.CONFIG, lambda v: type(v) is bool),
    c.FactField("record_kind", c.Role.CONFIG, values={"routeadvertisements", "frrconfiguration", "advertisement"}),
    *(
        c.FactField(name, c.Role.CONFIG, optional=True, domain=lambda v: isinstance(v, str))
        for name in ("routeadvertisement", "node", "prefix", "speaker", "receiver")
    ),
    c.FactField("uid", c.Role.CONFIG, uid_domain, optional=True),
    *(
        c.FactField(name, c.Role.CONFIG, optional=True, domain=lambda v: type(v) is int and v >= 0)
        for name in ("generation", "local_as", "remote_as")
    ),
    c.FactField("configuration", c.Role.CONFIG, _sequence, optional=True),
    *(c.FactField(name, c.Role.STATE, optional=True, values={True, False}) for name in ("accepted", "generated", "realized")),
    c.FactField(
        "session_state",
        c.Role.STATE,
        optional=True,
        values={"Established", "Idle", "Active", "Connect", "OpenSent", "OpenConfirm", "Unknown"},
    ),
)


def _expected_text(value):
    # Long identifiers are typed data, but the generic expectation schema treats
    # a long token-like string as a possible credential. Preserve every character
    # in bounded components instead of weakening that shared diagnostic guard.
    if isinstance(value, str) and len(value) >= 32:
        return [value[offset:offset + 16] for offset in range(0, len(value), 16)]
    return value


def configuration_entries(value, path=()):
    """Represent nested typed configuration within the flat expectation schema."""
    stored_path = [_expected_text(part) for part in path]
    if isinstance(value, Mapping):
        entries = [{"path": stored_path, "kind": "map", "keys": [_expected_text(key) for key in sorted(value)]}]
        for key in sorted(value):
            entries.extend(configuration_entries(value[key], (*path, key)))
        return entries
    if isinstance(value, (tuple, list)):
        entries = [{"path": stored_path, "kind": "sequence", "length": len(value)}]
        for index, child in enumerate(value):
            entries.extend(configuration_entries(child, (*path, index)))
        return entries
    stored = _expected_text(value)
    if isinstance(value, str) and isinstance(stored, list):
        return [{"path": stored_path, "kind": "text", "parts": stored}]
    return [{"path": stored_path, "kind": "scalar", "value": value}]


def _configuration(ra):
    spec = ra["spec"]
    return configuration_entries(
        {
            "advertisements": sorted(spec["advertisements"]),
            "network_selectors": spec["networkSelectors"],
            "frr_configuration_selector": spec["frrConfigurationSelector"],
            "node_selector": spec["nodeSelector"],
        }
    )


def decode(device, values, cell, *, unreadable):
    del unreadable
    objects = {kind: values["advertisement." + kind]["items"] for kind in READ_NAMES}
    ras, frrcs, states, sessions, nodes = (objects[kind] for kind in READ_NAMES)
    records = []
    for name, ra in ras.items():
        records.append(
            c.FactRecord(
                c.SubjectKey(device, cell, name),
                FIELDS,
                {
                    "key": name,
                    "present": True,
                    "record_kind": "routeadvertisements",
                    "uid": ra["uid"],
                    "generation": ra["generation"],
                    "configuration": _configuration(ra),
                    "accepted": ra["accepted"] and ra["observed_generation"] == ra["generation"],
                },
            )
        )
    user = {name: f for name, f in frrcs.items() if p.LABEL not in f["labels"] and f["reference"] is None}
    generated = {name: f for name, f in frrcs.items() if p.LABEL in f["labels"] and f["reference"] is not None}
    for name, frr in user.items():
        key = p.NAMESPACE + "/" + name
        records.append(
            c.FactRecord(
                c.SubjectKey(device, cell, key),
                FIELDS,
                {
                    "key": key,
                    "present": True,
                    "record_kind": "frrconfiguration",
                    "uid": frr["uid"],
                    "generation": frr["generation"],
                    "configuration": configuration_entries({"routers": frr["routers"], "node_selector": frr["node_selector"]}),
                },
            )
        )
    members = {}
    for node_name, node in nodes.items():
        for config_name, config in user.items():
            if not selects(config["node_selector"], node["labels"]):
                continue
            for router in config["routers"]:
                if router["vrf"] != "default":
                    continue
                for neighbor in router["neighbors"]:
                    for prefix in node["subnets"]:
                        selected = [
                            name
                            for name, ra in ras.items()
                            if ra["spec"]["targetVRF"] == "default"
                            and "PodNetwork" in ra["spec"]["advertisements"]
                            and any(s["networkSelectionType"] == "DefaultNetwork" for s in ra["spec"]["networkSelectors"])
                            and selects(ra["spec"]["nodeSelector"], node["labels"])
                            and selects(ra["spec"]["frrConfigurationSelector"], config["labels"])
                        ]
                        key = f"{prefix} from {node['address']} to {neighbor['address']}"
                        expected = {
                            "key": key,
                            "present": True,
                            "record_kind": "advertisement",
                            "routeadvertisement": selected[0] if len(selected) == 1 else "",
                            "node": node_name,
                            "prefix": prefix,
                            "speaker": node["address"],
                            "receiver": neighbor["address"],
                            "local_as": router["asn"],
                            "remote_as": neighbor["asn"],
                        }
                        matching = [
                            g
                            for g in generated.values()
                            if len(selected) == 1
                            and tuple(g["reference"]) == (selected[0], config_name, node_name)
                            and g["labels"].get(p.LABEL) == selected[0]
                        ]
                        expected["generated"] = any(
                            any(
                                r["asn"] == router["asn"]
                                and r["vrf"] == router["vrf"]
                                and prefix in r["prefixes"]
                                and any(
                                    n["address"] == neighbor["address"] and n["asn"] == neighbor["asn"] and prefix in n["prefixes"]
                                    for n in r["neighbors"]
                                )
                                for r in g["routers"]
                            )
                            for g in matching
                        )
                        state = states.get(node_name)
                        expected["realized"] = bool(
                            state
                            and state["conversion_ok"]
                            and state["reload_ok"]
                            and any(
                                r["asn"] == router["asn"]
                                and r["vrf"] == router["vrf"]
                                and prefix in r["networks"]
                                and r["neighbors"].get(neighbor["address"]) == neighbor["asn"]
                                for r in state["routers"]
                            )
                        )
                        session = next((s for s in sessions.values() if s["node"] == node_name and s["peer"] == neighbor["address"]), None)
                        expected["session_state"] = session["state"] if session else "Unknown"
                        uncertain = len(selected) > 1
                        if key in members:
                            previous, was_uncertain = members[key]
                            uncertain |= was_uncertain or previous["routeadvertisement"] != expected["routeadvertisement"]
                            expected["generated"] &= previous["generated"]
                            expected["realized"] &= previous["realized"]
                        members[key] = (expected, uncertain)
    for key, (value, uncertain) in members.items():
        records.append(
            c.FactRecord(c.SubjectKey(device, cell, key), FIELDS, value,
                         frozenset({"routeadvertisement"}) if uncertain else frozenset(),
                         {"routeadvertisement": "selection_ambiguous"} if uncertain else {})
        )
    return c.FamilyFacts(tuple(records))


def rows_for(item):
    uid = "-".join(item.expected["uid"])
    if not uid_domain(uid):
        raise ValueError("invalid sealed object UID")
    rows = [
        c.Row(
            item.subject,
            "configuration",
            c.Equals(item.expected["configuration"]),
            c.Polarity.ASSERTED,
            "point",
            "point",
            "projected object configuration",
            detail="the observed configuration differs from the task",
        )
    ]
    if item.kind == CONFIGURED:
        rows.append(
            c.Row(
                item.subject,
                "uid",
                c.Equals(uid),
                c.Polarity.ASSERTED,
                "point",
                "point",
                "FRRConfiguration UID",
                failure_code="INTEGRITY_FAILED",
                detail="the observed FRRConfiguration is not the object the task wrote",
            )
        )
        return tuple(rows)
    rows.extend(
        (
            c.Row(
                item.subject,
                "uid",
                c.Equals(uid),
                c.Polarity.ASSERTED,
                "point",
                "point",
                "RouteAdvertisements object UID",
                failure_code="INTEGRITY_FAILED",
                detail="the observed RouteAdvertisements is not the object the task wrote",
            ),
            c.Row(
                item.subject,
                "accepted",
                c.Equals(True),
                c.Polarity.ASSERTED,
                "stable",
                "points",
                "Accepted at current generation",
                failure_code="CONVERGENCE_TIMEOUT",
                detail="RouteAdvertisements is not accepted at its current generation",
                missing_code="CONVERGENCE_TIMEOUT",
            ),
        )
    )
    where = (c.FieldIn("record_kind", {"advertisement"}), c.FieldIn("routeadvertisement", {item.peer}))
    for field in ("generated", "realized"):
        rows.append(
            c.SetRow(
                c.Scope(item.device, item.cell, where),
                c.Quantifier.EACH,
                field,
                c.Equals(True),
                c.Polarity.ASSERTED,
                "stable",
                "points",
                "per-node prefix and neighbor",
                failure_code="CONVERGENCE_TIMEOUT",
                detail="the selected prefix and neighbor are not " + field,
                missing_code="CONVERGENCE_TIMEOUT",
                missing_detail="RouteAdvertisements selects no node, neighbor and prefix",
            )
        )
    return tuple(rows)


def omega(intents):
    for intent in intents:
        kind = REALIZED if intent.get("record_kind") == "routeadvertisements" else CONFIGURED
        names = (
            ("advertisements", "network_selectors", "frr_configuration_selector", "node_selector")
            if kind == REALIZED
            else ("routers", "node_selector")
        )
        configuration = {name: _plain(intent.get(name)) for name in names}
        if kind == REALIZED:
            configuration["advertisements"] = sorted(configuration["advertisements"])
        expected = {"configuration": configuration_entries(configuration), "uid": intent.get("uid").split("-")}
        identity = hashlib.sha256(repr((intent.subject, kind)).encode()).hexdigest()[:16]
        item = Obligation(identity, intent.device, kind, intent.peer, expected, cell=intent.cell, category="advertisement")
        yield replace(item, rows=rows_for(item))


CATEGORY = c.Category(
    "advertisement",
    ("vrf", "afi", "safi"),
    ATTRIBUTES,
    FIELDS,
    (c.ClaimKind(REALIZED, READS, True), c.ClaimKind(CONFIGURED, READS)),
    omega,
    rows_for,
    decode,
    lambda cell: "cluster advertisement configuration and realization",
    key_domain,
    c.PreservationSpec(
        c.Health("realized", c.Equals(True)),
        None,
        lambda cell, count=None: "advertisements healthy at read; health across the change is not claimed",
    ),
    creatable=True,
)
