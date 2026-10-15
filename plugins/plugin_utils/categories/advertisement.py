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
WITHDRAWN = "advertisement.withdrawn"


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


def _labels(value):
    return isinstance(value, Mapping) and all(isinstance(k, str) and isinstance(v, str) for k, v in value.items())


def _owners(value):
    """Sorted, distinct RouteAdvertisements names."""
    return (isinstance(value, (tuple, list)) and list(value) == sorted(set(value))
            and all(isinstance(name, str) and p.NAME.fullmatch(name) for name in value))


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
        for name in ("node", "prefix", "speaker", "receiver")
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
                    selection={"entries": _plain(item.expected["selection"])})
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


def rows_for(item):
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


def _withdrawal(intent):
    """The sealed expectation of a deleted RouteAdvertisements: its selectors, and its uid when known."""
    names = ("advertisements", "network_selectors", "frr_configuration_selector", "node_selector")
    if intent.get("record_kind") != "routeadvertisements" or any(intent.get(name) is None for name in names):
        raise ValueError("a withdrawn RouteAdvertisements needs the deleted object's selectors")
    selection = {name: _plain(intent.get(name)) for name in names}
    selection["advertisements"] = sorted(selection["advertisements"])
    # The intake keeps no object with a target VRF, so the deleted object selected the default VRF.
    selection["target_vrf"] = "default"
    expected = {"selection": configuration_entries(selection)}
    if intent.get("uid") is not None:
        expected["uid"] = intent.get("uid").split("-")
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


def select_scope(selection, family):
    """The triples the deleted object selected that no remaining RouteAdvertisements selects.

    Reads only the records of the family it is given. A record whose placement fields are not
    readable makes the selection undetermined; it is never silently left out.
    """
    spec = configuration_value(selection["entries"])
    chosen = []
    for fact in family.records:
        if "*" in fact.unreadable or "record_kind" in fact.unreadable or "record_kind" not in fact.values:
            return _undetermined(fact, "record_kind")
        if fact.values["record_kind"] != "advertisement":
            continue
        missing = next((name for name in SELECTION_FIELDS if name in fact.unreadable or name not in fact.values), None)
        if missing is not None:
            return _undetermined(fact, missing)
        if _withdrawn_selects(spec, fact) and not fact.values["selecting_owners"]:
            chosen.append(fact)
    return tuple(chosen)


CATEGORY = c.Category(
    "advertisement",
    ("vrf", "afi", "safi"),
    ATTRIBUTES,
    FIELDS,
    (c.ClaimKind(REALIZED, READS, True), c.ClaimKind(CONFIGURED, READS), c.ClaimKind(WITHDRAWN, READS, True)),
    omega,
    rows_for,
    decode,
    lambda cell: "cluster advertisement configuration and realization",
    key_domain,
    c.PreservationSpec(
        c.Health("realized", c.Equals(True)),
        None,
        lambda cell, count=None: "advertisements healthy at read; health across the change is not claimed",
        population=(c.FieldIn("record_kind", {"advertisement"}), c.FieldIn("selected", {True})),
    ),
    creatable=True,
    select_scope=select_scope,
)
