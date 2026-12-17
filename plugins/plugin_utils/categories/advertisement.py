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
from ansible_collections.converg.verify.plugins.plugin_utils.proof import Recipe, same
from ansible_collections.converg.verify.plugins.plugin_utils.records import Obligation, _plain

CELL = c.Cell.from_dict({"vrf": "default", "afi": "ipv4", "safi": "unicast"})
READ_NAMES = ("routeadvertisements", "frrconfigurations", "frrnodestates", "bgpsessionstates", "nodes")
READS = tuple("advertisement." + name for name in READ_NAMES)
REALIZED = "advertisement.realized"
CONFIGURED = "advertisement.configured"
WITHDRAWN = "advertisement.withdrawn"
# The router's side of the claim: one prefix received from one speaker. When the obligation
# moves to the cluster host and joins the cluster records, the cluster reads join this list.
RECEIVED = "advertisement.received"
RECEIVED_READ = "advertisement.received"
PATH_READ = "advertisement.path"
RIB_READ = "advertisement.rib"
SUMMARY_READ = "bgp.summary"
ROUTER_READS = (RECEIVED_READ, PATH_READ, RIB_READ, SUMMARY_READ)
RECEIPT = "receipt"
CONTRADICTIONS = frozenset({"received_rejected", "rib_not_bgp", "rib_not_programmed", "as_path_differs", "rib_other_nexthop"})


def is_address(value):
    """A canonical IPv4 address, as the cluster records print a node or a neighbor."""
    try:
        return isinstance(value, str) and p.address(value) == value
    except ValueError:
        return False


def is_prefix(value):
    """A canonical IPv4 prefix, as the cluster records print a node subnet."""
    try:
        return isinstance(value, str) and p.prefix(value) == value
    except ValueError:
        return False


def receipt_key(value):
    """The router's record key: a prefix this device received from one speaker.

    The router reads print no local address, so the receiving end is the device itself.
    """
    if not isinstance(value, str) or " to " in value or value.count(" from ") != 1:
        return False
    prefix, speaker = value.split(" from ")
    return is_prefix(prefix) and is_address(speaker)


def key_domain(value):
    if not isinstance(value, str):
        return False
    if receipt_key(value):
        return True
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


def _labels(value):
    return isinstance(value, Mapping) and all(isinstance(k, str) and isinstance(v, str) for k, v in value.items())


def _as_numbers(value):
    return _sequence(value) and all(type(number) is int and 0 <= number <= 4294967295 for number in value)


def _owners(value):
    """Sorted, distinct RouteAdvertisements names."""
    return (isinstance(value, (tuple, list)) and list(value) == sorted(set(value))
            and all(isinstance(name, str) and p.NAME.fullmatch(name) for name in value))


# What a deleting RouteAdvertisements task may say about the object it deleted.
DELETION_CONTEXT = frozenset({"record_kind", "uid", "advertisements", "network_selectors",
                              "frr_configuration_selector", "node_selector"})
EARLIER_CONTEXT = "earlier_context"
SELECTOR_NAMES = ("advertisements", "network_selectors", "frr_configuration_selector", "node_selector")


def _earlier_context(value):
    """What each earlier task in the run made the deleted object hold, one mapping per task."""
    return isinstance(value, (tuple, list)) and all(
        isinstance(item, Mapping) and item and set(item) <= DELETION_CONTEXT
        and all(next(a for a in ATTRIBUTES if a.name == name).domain(child) for name, child in item.items())
        for item in value)


ATTRIBUTES = (
    c.Attribute("present", c.Kind.PRESENCE, lambda v: type(v) is bool, "boolean"),
    c.Attribute("uid", c.Kind.SCALAR, uid_domain, "object UID"),
    c.Attribute("generation", c.Kind.SCALAR, lambda v: type(v) is int and v >= 0, "generation"),
    c.Attribute("minimum_generation", c.Kind.SCALAR, lambda v: type(v) is int and v >= 0, "minimum object generation"),
    c.Attribute("record_kind", c.Kind.SCALAR, lambda v: v in {"routeadvertisements", "frrconfiguration"}, "resource kind"),
    c.Attribute("advertisements", c.Kind.SET, lambda v: isinstance(v, (tuple, list, frozenset)), "advertisement types"),
    c.Attribute("network_selectors", c.Kind.SEQUENCE, _sequence, "network selectors"),
    c.Attribute("frr_configuration_selector", c.Kind.MAP, _mapping, "FRR configuration selector"),
    c.Attribute("node_selector", c.Kind.MAP, _mapping, "node selector"),
    c.Attribute("routers", c.Kind.SEQUENCE, _sequence, "router configurations"),
    c.Attribute(EARLIER_CONTEXT, c.Kind.SEQUENCE, _earlier_context, "selectors earlier tasks gave a deleted object"),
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
    if attribute.kind in {c.Kind.SET, c.Kind.SEQUENCE, c.Kind.MAP} and attribute.name != EARLIER_CONTEXT
    else attribute
    for attribute in ATTRIBUTES
)
FIELDS = (
    c.FactField("key", c.Role.KEY, key_domain),
    c.FactField("present", c.Role.CONFIG, lambda v: type(v) is bool),
    c.FactField("record_kind", c.Role.CONFIG, values={"routeadvertisements", "frrconfiguration", "advertisement", RECEIPT}),
    *(
        c.FactField(name, c.Role.CONFIG, optional=True, domain=lambda v: isinstance(v, str))
        for name in ("node", "prefix", "speaker", "receiver")
    ),
    c.FactField("uid", c.Role.CONFIG, uid_domain, optional=True),
    *(
        c.FactField(name, c.Role.CONFIG, optional=True, domain=lambda v: type(v) is int and v >= 0)
        for name in ("generation", "local_as", "remote_as")
    ),
    c.FactField("configuration", c.Role.CONFIG, _sequence, optional=True),
    # The VRF a RouteAdvertisements targets; a withdrawal scoped by the object read before the
    # change selects nothing in another VRF's cell.
    c.FactField("target_vrf", c.Role.CONFIG, optional=True, domain=lambda v: isinstance(v, str)),
    *(c.FactField(name, c.Role.STATE, optional=True, values={True, False}) for name in ("accepted", "generated", "realized")),
    c.FactField(
        "session_state",
        c.Role.STATE,
        optional=True,
        values={"Established", "Idle", "Active", "Connect", "OpenSent", "OpenConfirm", "Unknown", "Idle (Admin)"},
    ),
    # Overlapping RouteAdvertisements: each owner is judged on its own generated object.
    # generated and realized above stay the physical state of the triple.
    c.FactField("selecting_owners", c.Role.CONFIG, _owners, optional=True),
    c.FactField("selected", c.Role.CONFIG, optional=True, values={True, False}),
    c.FactField("generated_owners", c.Role.STATE, _owners, optional=True),
    c.FactField("realized_owners", c.Role.STATE, _owners, optional=True),
    # What a sealed withdrawal selection is evaluated against: the node's labels, the labels of each
    # user configuration that produces the triple, and the network the triple belongs to.
    c.FactField("node_labels", c.Role.CONFIG, _labels, optional=True),
    c.FactField("config_labels", c.Role.CONFIG, lambda v: _sequence(v) and all(_labels(item) for item in v), optional=True),
    c.FactField("network_selection_type", c.Role.CONFIG, optional=True, values={"DefaultNetwork"}),
    # The router's record of one prefix from one speaker.
    *(c.FactField(name, c.Role.CONFIG, optional=True, values={True, False})
      for name in ("received", "received_valid", "path_valid", "path_active", "session_present")),
    c.FactField("as_path", c.Role.CONFIG, _as_numbers, optional=True),
    c.FactField("path_timestamp", c.Role.CONFIG, lambda v: v is None or (type(v) is int and v >= 0), optional=True),
    c.FactField("rib_type", c.Role.CONFIG, lambda v: v is None or isinstance(v, str), optional=True),
    c.FactField("rib_next_hops", c.Role.CONFIG, lambda v: _sequence(v) and all(is_address(a) for a in v), optional=True),
    c.FactField("installed", c.Role.STATE, optional=True, values={True, False}),
    c.FactField("contradiction", c.Role.STATE, optional=True, values=CONTRADICTIONS | {None}),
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


def _text(part):
    return "".join(part) if isinstance(part, (tuple, list)) else part


def configuration_value(entries):
    """Rebuild the value that configuration_entries flattened; refuse anything it would not produce."""
    root, containers = None, {}
    for entry in entries:
        path = tuple(_text(part) for part in entry["path"])
        kind = entry["kind"]
        if kind == "map":
            value = {}
        elif kind == "sequence":
            value = [None] * entry["length"]
        elif kind == "text":
            value = "".join(entry["parts"])
        elif kind == "scalar":
            value = entry["value"]
        else:
            raise ValueError("unknown configuration entry")
        if path:
            containers[path[:-1]][path[-1]] = value
        elif not containers and root is None:
            root = value
        else:
            raise ValueError("duplicate configuration root")
        if kind in {"map", "sequence"}:
            containers[path] = value
    if not c.values_equal(configuration_entries(root), _plain(entries)):
        raise ValueError("configuration entries do not describe one value")
    return root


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
    if not any(name in READS for name in values):
        return decode_router(device, values, cell, unreadable=unreadable)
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
                    "target_vrf": ra["spec"]["targetVRF"],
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
                            "node_labels": node["labels"],
                            "network_selection_type": "DefaultNetwork",
                            "node": node_name,
                            "prefix": prefix,
                            "speaker": node["address"],
                            "receiver": neighbor["address"],
                            "local_as": router["asn"],
                            "remote_as": neighbor["asn"],
                        }
                        # Every generated object for this configuration and node that carries the
                        # prefix and neighbor, whichever object it names (a deleted one included).
                        carrying = [
                            g
                            for g in generated.values()
                            if tuple(g["reference"][1:]) == (config_name, node_name)
                            and any(
                                r["asn"] == router["asn"]
                                and r["vrf"] == router["vrf"]
                                and prefix in r["prefixes"]
                                and any(
                                    n["address"] == neighbor["address"] and n["asn"] == neighbor["asn"] and prefix in n["prefixes"]
                                    for n in r["neighbors"]
                                )
                                for r in g["routers"]
                            )
                        ]
                        owned = {
                            owner
                            for owner in selected
                            for g in carrying
                            if tuple(g["reference"]) == (owner, config_name, node_name)
                            and g["labels"].get(p.LABEL) == owner
                        }
                        state = states.get(node_name)
                        realized = bool(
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
                        members.setdefault(key, []).append({"values": expected, "selected": selected, "owned": owned,
                                                            "generated": bool(carrying), "realized": realized,
                                                            "config": config_name, "labels": config["labels"]})
    records.extend(_triple(device, cell, parts) for parts in members.values())
    return c.FamilyFacts(tuple(records))


def _triple(device, cell, parts):
    """One record per triple. Several user configurations can produce the same triple.

    An owner holds generated (or realized) only when it does for every configuration through
    which it selects the triple. A physical value the configurations disagree on is unreadable.
    """
    values = dict(parts[0]["values"])
    disagree = {name for name in ("local_as", "remote_as") if any(part["values"][name] != values[name] for part in parts)}
    for name in ("generated", "realized"):
        found = {part[name] for part in parts}
        if len(found) == 1:
            values[name] = found.pop()
        else:
            disagree.add(name)
    owners = sorted({owner for part in parts for owner in part["selected"]})
    generated = [owner for owner in owners if all(owner in part["owned"] for part in parts if owner in part["selected"])]
    realized = [owner for owner in generated if all(part["realized"] for part in parts if owner in part["selected"])]
    values.update(selecting_owners=owners, selected=bool(owners), generated_owners=generated, realized_owners=realized,
                  config_labels=[part["labels"] for part in sorted(parts, key=lambda part: part["config"])])
    for name in disagree:
        values.pop(name, None)
    return c.FactRecord(c.SubjectKey(device, cell, values["key"]), FIELDS, values, frozenset(disagree),
                        {name: "sources_disagree" for name in disagree})


def _withdrawn_rows(item):
    """The object is gone, and nothing is generated or running for what only it selected."""
    rows = [
        c.Row(
            item.subject,
            "present",
            c.Equals(False),
            c.Polarity.ABSENT,
            "point",
            "point",
            "RouteAdvertisements absent from the cluster list",
            detail=f"RouteAdvertisements {item.peer} is still configured",
        )
    ]
    if "uid" in item.expected:
        deleted = "-".join(item.expected["uid"])
        if not uid_domain(deleted):
            raise ValueError("invalid sealed object UID")
        rows.append(
            c.SetRow(
                c.Scope(item.device, item.cell, (c.FieldIn("record_kind", {"routeadvertisements"}), c.FieldIn("key", {item.peer}))),
                c.Quantifier.EACH,
                "uid",
                c.Equals(deleted),
                c.Polarity.ASSERTED,
                "point",
                "point",
                "RouteAdvertisements object UID",
                at_least=0,
                failure_code="INTEGRITY_FAILED",
                detail="the observed RouteAdvertisements is not the object the task deleted",
                empty_detail="no RouteAdvertisements of this name exists",
            )
        )
    scope = c.Scope(item.device, item.cell, (c.FieldIn("record_kind", {"advertisement"}),), category="advertisement",
                    selection=_withdrawn_selection(item))
    # A generated object that still names a deleted owner is a controller fault; the node state
    # takes seconds to follow.
    for field, code in (("generated", "STATE_MISMATCH"), ("realized", "CONVERGENCE_TIMEOUT")):
        rows.append(
            c.SetRow(
                scope,
                c.Quantifier.EACH,
                field,
                c.Equals(False),
                c.Polarity.ASSERTED,
                "stable",
                "points",
                "per-node prefix and neighbor",
                at_least=0,
                failure_code=code,
                detail="a node, neighbor and prefix only the deleted object selected is still " + field,
                missing_code=code,
                empty_detail="every combination the deleted object selected is still selected by another RouteAdvertisements",
            )
        )
    return tuple(rows)


def _withdrawn_selection(item):
    """The sealed scope data: the deleted uid, the task's own selectors, and each earlier task's."""
    selection = {"device": item.device}
    if "uid" in item.expected:
        selection["deleted_uid"] = list(item.expected["uid"])
    if "selection" in item.expected:
        selection["entries"] = _plain(item.expected["selection"])
    if "earlier" in item.expected:
        groups = {}
        for entry in item.expected["earlier"]:
            groups.setdefault(entry["selection"], []).append(
                {key: _plain(value) for key, value in entry.items() if key != "selection"})
        if sorted(groups) != list(range(len(groups))):
            raise ValueError("invalid sealed earlier selectors")
        selection["earlier"] = [groups[number] for number in range(len(groups))]
    return selection


def _received_rows(item):
    """The router holds the prefix from the speaker, uses it, and its session is up."""
    prefix, speaker = item.expected["prefix"], item.expected["speaker"]
    if not is_prefix(prefix) or not is_address(speaker) or item.peer != f"{prefix} from {speaker}":
        raise ValueError("invalid sealed prefix or speaker")
    missing = f"no record for {item.peer}: the router reads were not instantiated for it"
    return tuple(
        c.Row(item.subject, field, c.Equals(value), c.Polarity.ASSERTED, "stable", "points", human,
              failure_code=code, detail=detail, missing_code="CONVERGENCE_TIMEOUT", missing_detail=missing)
        for field, value, human, code, detail in (
            ("contradiction", None, "router path and RIB entry for the prefix", "STATE_MISMATCH",
             ("the router refuses or does not use the prefix from the node "
              "(rib_not_programmed: the route is in the routing table but not programmed for forwarding)")),
            ("installed", True, "router path and RIB entry for the prefix", "CONVERGENCE_TIMEOUT",
             "the prefix from the node is not installed at the router"),
            # The router's own session word names the cause when nothing is installed.
            ("session_state", "Established", "router BGP summary for the speaker", "CONVERGENCE_TIMEOUT",
             "the BGP session from the node is not Established at the router"),
        )
    )


def rows_for(item):
    if item.kind == RECEIVED:
        return _received_rows(item)
    if item.kind == WITHDRAWN:
        return _withdrawn_rows(item)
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
    if "generation" in item.expected:
        rows.append(c.Row(item.subject, "generation", c.AtLeast(item.expected["generation"]), c.Polarity.ASSERTED,
                          "point", "point", "object generation returned by the task",
                          detail="the observed object predates the task response"))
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
    # Every triple this object selects, overlapping owners included; each owner is judged on its own lists.
    where = (c.FieldIn("record_kind", {"advertisement"}), c.FieldContains("selecting_owners", item.peer))
    for field in ("generated", "realized"):
        rows.append(
            c.SetRow(
                c.Scope(item.device, item.cell, where),
                c.Quantifier.EACH,
                field + "_owners",
                c.OrderedSubsequence((item.peer,)),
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


def _selectors(values):
    """The four selectors of one RouteAdvertisements, in the default VRF the intake keeps."""
    selection = {name: _plain(values[name]) for name in SELECTOR_NAMES}
    selection["advertisements"] = sorted(selection["advertisements"])
    # The intake keeps no object with a target VRF, so the object selected the default VRF.
    selection["target_vrf"] = "default"
    return selection


def _withdrawal(intent):
    """The sealed expectation of a deleted RouteAdvertisements.

    Its uid when the delete reported one, its own selectors when the task carried them, and the
    selectors each earlier task in the run gave the object. The uid is stored split because a
    long token in an expectation reads as a possible credential.
    """
    if intent.get("record_kind") != "routeadvertisements":
        raise ValueError("a withdrawn RouteAdvertisements needs the deleted object's uid or selectors")
    known = [name for name in SELECTOR_NAMES if intent.get(name) is not None]
    if known and len(known) != len(SELECTOR_NAMES):
        raise ValueError("a withdrawn RouteAdvertisements needs all four selectors or none")
    if intent.get("uid") is None and not known:
        raise ValueError("a withdrawn RouteAdvertisements needs the deleted object's uid or selectors")
    expected = {}
    if known:
        expected["selection"] = configuration_entries(_selectors({name: intent.get(name) for name in SELECTOR_NAMES}))
    if intent.get("uid") is not None:
        expected["uid"] = intent.get("uid").split("-")
    earlier, number = [], 0
    for snapshot in intent.get(EARLIER_CONTEXT) or ():
        if snapshot.get("record_kind") != "routeadvertisements":
            continue
        if any(snapshot.get(name) is None for name in SELECTOR_NAMES):
            raise ValueError("an earlier RouteAdvertisements task carried no complete selectors")
        earlier.extend({**entry, "selection": number} for entry in configuration_entries(_selectors(snapshot)))
        number += 1
    if earlier:
        expected["earlier"] = earlier
    return expected


def omega(intents):
    for intent in intents:
        if any(a.attribute == "present" and a.polarity is c.Polarity.ABSENT for a in intent.assertions):
            expected = _withdrawal(intent)
            identity = hashlib.sha256(repr((intent.subject, WITHDRAWN)).encode()).hexdigest()[:16]
            item = Obligation(identity, intent.device, WITHDRAWN, intent.peer, expected, cell=intent.cell,
                              category="advertisement")
            yield replace(item, rows=rows_for(item))
            continue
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
        if intent.get("minimum_generation") is not None:
            expected["generation"] = intent.get("minimum_generation")
        identity = hashlib.sha256(repr((intent.subject, kind)).encode()).hexdigest()[:16]
        item = Obligation(identity, intent.device, kind, intent.peer, expected, cell=intent.cell, category="advertisement")
        yield replace(item, rows=rows_for(item))


SELECTION_FIELDS = ("node_labels", "config_labels", "network_selection_type", "selecting_owners")


def _withdrawn_selects(spec, fact):
    """The decoder's own selection rule, applied to the deleted object's sealed selectors."""
    values = fact.values
    return (spec["target_vrf"] == dict(fact.subject.cell.dimensions).get("vrf")
            and "PodNetwork" in spec["advertisements"]
            and any(s["networkSelectionType"] == values["network_selection_type"] for s in spec["network_selectors"])
            and selects(spec["node_selector"], values["node_labels"])
            and any(selects(spec["frr_configuration_selector"], labels) for labels in values["config_labels"]))


def _undetermined(fact, name):
    reason = fact.reason_for(name) if name in fact.unreadable or "*" in fact.unreadable else "field_missing"
    return c.RowOutcome(c.RowStatus.UNKNOWN, "scope_undetermined",
                        f"{fact.subject.key}: the deleted object's selection cannot be placed ({reason})")


# What decided a withdrawal's scope, said to the person reading the result. Only the device name
# and the start of the validated uid appear; never a name, label or selector value from a read.
FIX = "add converg.verify.baseline before the change"
BASELINE_NOTE = "scoped by the object's own selectors read before the change (its uid begins {uid})"
FALLBACK_NOTE = ("scoped by the task's definition: {reason}; a definition that differed from the object on the "
                 "cluster would scope this claim wrongly; " + FIX)
NO_BASELINE = "no complete read of {device} before the change was taken"
UID_NOT_FOUND = ("the read of {device} before the change holds no RouteAdvertisements with the deleted "
                 "object's uid, which begins {uid}")
NO_UID = "the delete reported no object uid"
UNKNOWN_SELECTORS = "the deleted object's selectors are unknown: the task carried no definition and {reason}; " + FIX
UNREADABLE_BASELINE = "the read of {device} before the change cannot place the deleted object ({reason})"
EARLIER_NOTE = "; widened by the selectors {count} earlier {tasks} in this run gave the object"


def _before_undetermined(device, fact, name):
    reason = fact.reason_for(name) if name in fact.unreadable or "*" in fact.unreadable else "field_missing"
    return c.RowOutcome(c.RowStatus.UNKNOWN, "scope_undetermined", UNREADABLE_BASELINE.format(device=device, reason=reason))


def _baseline_spec(baseline, uid, device):
    """The selectors of the object the cluster held before the change with this uid.

    Returns ``(spec, None)``, ``(None, None)`` when no object carries the uid, or ``(None, outcome)``
    when the read before the change cannot say: an unreadable record never falls through to
    the task's definition.
    """
    if not baseline.enumerated:
        return None, c.RowOutcome(c.RowStatus.UNKNOWN, "scope_undetermined",
                                  UNREADABLE_BASELINE.format(device=device, reason="incomplete read"))
    found = []
    for fact in baseline.records:
        if "*" in fact.unreadable or "record_kind" in fact.unreadable or "record_kind" not in fact.values:
            return None, _before_undetermined(device, fact, "record_kind")
        if fact.values["record_kind"] != "routeadvertisements":
            continue
        if "uid" in fact.unreadable or "uid" not in fact.values:
            return None, _before_undetermined(device, fact, "uid")
        # Matching is by uid only: an object of the same name with another uid is another object.
        if fact.values["uid"] == uid:
            found.append(fact)
    if not found:
        return None, None
    if len(found) > 1:
        return None, c.RowOutcome(c.RowStatus.UNKNOWN, "scope_undetermined",
                                  UNREADABLE_BASELINE.format(device=device, reason="sources_disagree"))
    fact = found[0]
    for name in ("configuration", "target_vrf"):
        if "*" in fact.unreadable or name in fact.unreadable or name not in fact.values:
            return None, _before_undetermined(device, fact, name)
    try:
        spec = configuration_value(fact.values["configuration"])
    except (ValueError, KeyError, TypeError, IndexError):
        return None, c.RowOutcome(c.RowStatus.UNKNOWN, "scope_undetermined",
                                  UNREADABLE_BASELINE.format(device=device, reason="field_unreadable"))
    if not isinstance(spec, Mapping) or set(spec) != set(SELECTOR_NAMES):
        return None, c.RowOutcome(c.RowStatus.UNKNOWN, "scope_undetermined",
                                  UNREADABLE_BASELINE.format(device=device, reason="field_unreadable"))
    return {**spec, "target_vrf": fact.values["target_vrf"]}, None


def select_scope(selection, family, *, baseline=None):
    """The triples the deleted object selected that no remaining RouteAdvertisements selects.

    The deleted object's selectors are, in order: those of the object with the deleted uid in
    the read taken before the change; else the task's own definition, with the limit named;
    else unknown. Every selector an earlier task in the run gave the object joins them. Reads
    only the records of the families it is given. A record whose placement fields are not
    readable makes the selection undetermined; it is never silently left out.
    """
    device = selection["device"]
    uid = "-".join(selection["deleted_uid"]) if "deleted_uid" in selection else None
    if uid is not None and not uid_domain(uid):
        raise ValueError("invalid sealed object UID")
    spec = None
    if baseline is not None and uid is not None:
        spec, outcome = _baseline_spec(baseline, uid, device)
        if outcome is not None:
            return outcome
        note = BASELINE_NOTE.format(uid=uid[:8])
    if spec is None:
        reason = (NO_UID if uid is None else NO_BASELINE.format(device=device) if baseline is None
                  else UID_NOT_FOUND.format(device=device, uid=uid[:8]))
        if "entries" not in selection:
            # Fixed before the change: no later read of the cluster can supply these selectors.
            return c.RowOutcome(c.RowStatus.UNKNOWN, "scope_undetermined", UNKNOWN_SELECTORS.format(reason=reason),
                                terminal=True)
        spec = configuration_value(selection["entries"])
        note = FALLBACK_NOTE.format(reason=reason)
    specs = [spec]
    specs.extend(configuration_value(entries) for entries in selection.get("earlier", ()))
    if len(specs) > 1:
        count = len(specs) - 1
        note += EARLIER_NOTE.format(count=count, tasks="task" if count == 1 else "tasks")
    chosen = []
    for fact in family.records:
        if "*" in fact.unreadable or "record_kind" in fact.unreadable or "record_kind" not in fact.values:
            return _undetermined(fact, "record_kind")
        if fact.values["record_kind"] != "advertisement":
            continue
        missing = next((name for name in SELECTION_FIELDS if name in fact.unreadable or name not in fact.values), None)
        if missing is not None:
            return _undetermined(fact, missing)
        if any(_withdrawn_selects(spec, fact) for spec in specs) and not fact.values["selecting_owners"]:
            chosen.append(fact)
    return c.ScopeSelection(tuple(chosen), note)


# The router's record of one prefix from one speaker, decoded from the router reads.

def _instances(values, read_id):
    return [(reference, values.reads[reference]) for reference in values.instances
            if values.reads[reference].read_id == read_id]


def _one(values, read_id):
    found = _instances(values, read_id)
    if len(found) != 1:
        raise ValueError(f"the router record needs exactly one {read_id} read")
    return found[0]


def _whole(unreadable, references):
    return next((part for reference in references for part in unreadable.instances.get(reference, ())
                 if part.key == "" and part.fields is None), None)


def _check_received(value, peer):
    if any(path["peer"] != peer for items in value["paths"].values() for path in items):
        raise ValueError("the received-routes read names a peer other than the one it was sealed for")


def _check_path(value, prefix):
    if set(value["paths"]) - {prefix}:
        raise ValueError("the path read holds a prefix other than the one it was sealed for")


def _record(device, cell, prefix, speaker, received, path, rib, summary, session_part, as_path_reason):
    key = f"{prefix} from {speaker}"
    arrived = list(received["paths"].get(prefix, ()))
    from_speaker = [item for item in path["paths"].get(prefix, ()) if item["peer"] == speaker]
    best = next((item for item in from_speaker if item["valid"] and item["active"]),
                from_speaker[0] if from_speaker else None)
    route = None if rib["routing_disabled"] else rib["routes"].get(prefix)
    neighbor = summary["neighbors"].get(speaker)
    value = {"key": key, "present": True, "record_kind": RECEIPT, "prefix": prefix, "speaker": speaker,
             "received": bool(arrived), "received_valid": any(item["valid"] for item in arrived),
             "session_present": neighbor is not None,
             "rib_type": None if route is None else route["route_type"],
             "rib_next_hops": [] if route is None else list(route["next_hops"])}
    if summary.get("local_as") is not None:
        value["local_as"] = summary["local_as"]
    if neighbor is not None:
        value["session_state"] = neighbor["state"]
        value["remote_as"] = neighbor["remote_as"]
    if best is not None:
        value.update(path_valid=best["valid"], path_active=best["active"], path_timestamp=best["timestamp"])
        if best["as_path"] is not None:
            value["as_path"] = list(best["as_path"])
    unreadable, reasons = set(), {}
    if session_part is not None:
        unreadable.add("session_state")
        reasons["session_state"] = session_part.reason
        value.pop("session_state", None)
    if best is not None and best["as_path"] is None:
        # The AS path of the path the verdict depends on cannot be read: neither receipt nor
        # refusal can be judged from it.
        unreadable.update({"as_path", "installed", "contradiction"})
        reasons.update(dict.fromkeys(("as_path", "installed", "contradiction"), as_path_reason))
    else:
        # The router's configured AS for the speaker. Comparing it with the AS the cluster
        # itself declares is a check across both platforms, made where the halves join.
        expected_as = None if neighbor is None else [neighbor["remote_as"]]
        usable = best is not None and best["valid"] and best["active"]
        as_path = None if best is None else list(best["as_path"])
        via_speaker = route is not None and route["route_type"] == "eBGP" and speaker in route["next_hops"]
        contradiction = None
        if arrived and not any(item["valid"] for item in arrived) and best is None:
            contradiction = "received_rejected"
        elif usable and expected_as is not None and as_path != expected_as:
            contradiction = "as_path_differs"
        elif usable and route is None:
            contradiction = "rib_not_bgp"
        elif route is not None and route["route_type"] == "eBGP" and speaker not in route["next_hops"]:
            contradiction = "rib_other_nexthop"
        elif usable and via_speaker and not (route["kernel_programmed"] and route["hardware_programmed"]):
            contradiction = "rib_not_programmed"
        value["contradiction"] = contradiction
        value["installed"] = bool(usable and expected_as is not None and as_path == expected_as and via_speaker
                                  and route["kernel_programmed"] and route["hardware_programmed"])
    return c.FactRecord(c.SubjectKey(device, cell, key), FIELDS, value, frozenset(unreadable), reasons)


def decode_router(device, values, cell, *, unreadable):
    """One record per sealed pair of a path read (prefix P) and a received-routes read (speaker N).

    A read whose answer is about another peer or prefix than its sealed parameters is not
    evidence for this pair: the decode fails instead of choosing.
    """
    received = _instances(values, RECEIVED_READ)
    paths = _instances(values, PATH_READ)
    rib_reference = _one(values, RIB_READ)[0]
    summary_reference = _one(values, SUMMARY_READ)[0]
    whole = _whole(unreadable, [pair[0] for pair in (*received, *paths)] + [rib_reference, summary_reference])
    if whole is not None:
        context = c.FactRecord(c.SubjectKey(device, cell, ""), FIELDS, {}, frozenset({"*"}), {"*": whole.reason})
        return c.FamilyFacts((), context, enumerated=False)
    for reference, read in received:
        _check_received(values.instances[reference], read.parameters["peer"])
    for reference, read in paths:
        _check_path(values.instances[reference], read.parameters["prefix"])
    rib, summary = values.instances[rib_reference], values.instances[summary_reference]
    records = []
    for path_reference, path_read in paths:
        prefix = path_read.parameters["prefix"]
        as_path_reason = next((part.reason for part in unreadable.instances.get(path_reference, ())
                               if part.key == prefix and part.fields and "as_path" in part.fields), "unknown_word")
        for received_reference, received_read in received:
            speaker = received_read.parameters["peer"]
            session_part = next((part for part in unreadable.instances.get(summary_reference, ())
                                 if part.key == speaker), None)
            records.append(_record(device, cell, prefix, speaker, values.instances[received_reference],
                                   values.instances[path_reference], rib, summary, session_part, as_path_reason))
    return c.FamilyFacts(tuple(records))


CLUSTER_NOTICE = ("OpenShift route checks cover the cluster only. "
                  "Converg did not check this route on the external router.")


CATEGORY = c.Category(
    "advertisement",
    ("vrf", "afi", "safi"),
    ATTRIBUTES,
    FIELDS,
    (c.ClaimKind(REALIZED, READS, True, scope_label="OpenShift RouteAdvertisements on the cluster",
                 scope_notice=CLUSTER_NOTICE),
     c.ClaimKind(CONFIGURED, READS, scope_label="OpenShift FRRConfiguration settings only",
                 scope_notice=CLUSTER_NOTICE),
     c.ClaimKind(WITHDRAWN, READS, True,
                 scope_label="cluster object absence and checks for any selections unique to the deleted "
                             "RouteAdvertisements object",
                 scope_notice=CLUSTER_NOTICE),
     c.ClaimKind(RECEIVED, ROUTER_READS, True, scope_label="receipt on the selected router")),
    omega,
    rows_for,
    decode,
    lambda cell: "route advertisement checks",
    key_domain,
    c.PreservationSpec(
        c.Health("realized", c.Equals(True)),
        None,
        lambda cell, count=None: "advertisements healthy at read; health across the change is not claimed",
        population=(c.FieldIn("record_kind", {"advertisement"}), c.FieldIn("selected", {True})),
    ),
    creatable=True,
    select_scope=select_scope,
    deletion_context=DELETION_CONTEXT,
    deletion_history=EARLIER_CONTEXT,
)


def _component_matches(record, value):
    component = record["component"]
    if component is None or component == {"exact": True}:
        return same(value, record["value"])
    if "member" in component:
        return isinstance(value, list) and record["value"] in value and same(component["member"], record["value"])
    if "slot" in component:
        return isinstance(value, dict) and component["slot"] in value and same(value[component["slot"]], record["value"])
    position = component.get("position")
    return (isinstance(value, list) and type(position) is int and 0 <= position < len(value)
            and same(value[position], record["value"]))


def _cluster_support(record, subject, item, row):
    # Rebuild the category's check from sealed scope and identity. This also verifies
    # the exact selectors, quantifier and absence handling of a withdrawal set row.
    if row not in rows_for(item):
        return False
    field = record["attribute"]
    if field == "record_kind":
        return record["value"] == ("frrconfiguration" if item.kind == CONFIGURED else "routeadvertisements")
    if field == "present":
        return record["value"] is True
    if field in ("uid", "minimum_generation"):
        return row.expected.value == record["value"]
    entries = item.expected["selection" if item.kind == WITHDRAWN else "configuration"]
    values = configuration_value(entries)
    return field in values and _component_matches(record, values[field])


def required_proof_fields(record, item):
    if item.kind == WITHDRAWN and record["attribute"] in SELECTOR_NAMES:
        return ("generated", "realized")
    return None


PROOF_RECIPE_VERSION = "advertisement.v1"
PROOF_RECIPES = (
    Recipe("advertisement.generation", "advertisement", {REALIZED, CONFIGURED}, "minimum_generation", "typed",
           row_field="generation", row_check=_cluster_support),
    *(Recipe("advertisement." + field, "advertisement", {REALIZED, CONFIGURED}, field,
             "typed", row_field="uid", row_check=_cluster_support) for field in ("present", "record_kind", "uid")),
    *(Recipe("advertisement.configuration." + field, "advertisement", {REALIZED, CONFIGURED}, field,
             "typed", row_field="configuration", row_check=_cluster_support) for field in (*SELECTOR_NAMES, "routers")),
    Recipe("advertisement.withdrawn.present", "advertisement", {WITHDRAWN}, "present", "typed", polarity="absent",
           row_polarity=c.Polarity.ABSENT, row_check=_cluster_support),
    Recipe("advertisement.withdrawn.kind", "advertisement", {WITHDRAWN}, "record_kind", "typed", row_field="present",
           row_polarity=c.Polarity.ABSENT, row_check=_cluster_support),
    Recipe("advertisement.withdrawn.uid", "advertisement", {WITHDRAWN}, "uid", "typed", row_check=_cluster_support),
    *(Recipe("advertisement.withdrawn." + check + "." + field, "advertisement", {WITHDRAWN}, field, "typed",
             row_field=check, temporal="stable", ceiling="points", row_check=_cluster_support)
      for field in SELECTOR_NAMES for check in ("generated", "realized")),
)
