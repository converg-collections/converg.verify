# SPDX-License-Identifier: GPL-3.0-or-later
"""EtherChannel membership, LACP state, and resource-module intent."""

from __future__ import annotations

# Exact types keep booleans distinct from integer configuration values.
# pylint: disable=unidiomatic-typecheck
import hashlib
from collections.abc import Mapping
from dataclasses import replace

from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
from ansible_collections.converg.verify.plugins.plugin_utils import interfaces, packs
from ansible_collections.converg.verify.plugins.plugin_utils.proof import Recipe
from ansible_collections.converg.verify.plugins.plugin_utils.records import Obligation

CELL = c.Cell()
SUMMARY_READ = "lag.summary"
BUNDLE_MEMBERS_READ = "lag.bundle_members"
LACP_INTERNAL_READ = "lag.lacp_internal"
LACP_NEIGHBOR_READ = "lag.lacp_neighbor"
SYS_ID_READ = "lag.sys_id"
COUNTERS_READ = "lag.counters"
PLATFORM_INTERFACES_READ = "platform.interfaces"
MODES = frozenset({"active", "passive", "on"})
MODE_SOURCES_DISAGREE = SOURCES_DISAGREE = "sources_disagree"
STATE_BITS = ("activity", "timeout", "aggregation", "synchronization", "collecting", "distributing", "defaulted", "expired")
MEMBER_STATES = frozenset({"bundled", "hot_standby", "suspended", "individual", "waiting", "down", "unsuitable", "inactive"})
PARTNER_FIELDS = ("partner_system", "partner_port", "partner_oper_key", "partner_state", "partner_age")


def key_domain(value):
    if value == "system":
        return True
    known = False
    for platform in packs.supported_platforms():
        try:
            if interfaces.canonical(platform, value) == value:
                return True
            known = True
        except interfaces.UnknownInterfaceType:
            continue
        except (interfaces.InterfaceNameError, TypeError):
            return False
    return not known and isinstance(value, str) and bool(value) and not any(char.isspace() for char in value)


def boolean(value):
    return type(value) is bool


def number(value):
    return type(value) is int and 0 <= value <= 65535


def names(value):
    return isinstance(value, (list, tuple, set, frozenset)) and all(key_domain(name) for name in value)


def text(value):
    return isinstance(value, str) and bool(value)


def optional(domain):
    return lambda value: value is None or domain(value)


FIELDS = (
    c.FactField("key", c.Role.KEY, key_domain),
    c.FactField("present", c.Role.CONFIG, boolean),
    c.FactField("kind", c.Role.CONFIG, values={"member", "bundle", "system"}, optional=True),
    *(
        c.FactField(name, c.Role.CONFIG, domain, optional=True)
        for name, domain in (
            ("bundle", optional(text)),
            ("configured_bundle", optional(text)),
            ("mode", lambda value: value in MODES),
            ("mode_source", text),
            ("admin_down", boolean),
            ("members", names),
            ("layer", text),
            ("protocol", optional(text)),
            ("actor_oper_key", number),
            ("actor_port_priority", number),
            ("rate", lambda value: value in {"fast", "slow"}),
            ("partner_system", optional(lambda value: isinstance(value, (list, tuple)) and len(value) == 2)),
            ("partner_oper_key", optional(number)),
            ("partner_port", optional(number)),
            ("system_priority", number),
            ("system_mac", text),
            ("min_links", optional(number)),
            ("lacp_max_bundle", optional(lambda value: type(value) is int and 1 <= value <= 8)),
            ("lacp_fast_switchover", boolean),
            ("raw_mode", optional(text)),
            ("raw_member_state", optional(text)),
            ("raw_reason", optional(lambda value: isinstance(value, str))),
        )
    ),
    c.FactField("member_state", c.Role.STATE, values=MEMBER_STATES, optional=True),
    *(
        c.FactField(name, c.Role.STATE, optional(boolean), optional=True)
        for name in ("oper_up", "partner_fresh", "multiple_bundled", *(f"{role}_{bit}" for role in ("actor", "partner") for bit in STATE_BITS))
    ),
    c.FactField("partner_consistent", c.Role.STATE, optional(boolean), optional=True),
    c.FactField("max_bundle_effective", c.Role.STATE, boolean, optional=True),
    *(c.FactField(name, c.Role.STATE, number, optional=True) for name in ("active_count", "standby_count", "active_members")),
    *(c.FactField(name, c.Role.STATE, optional(lambda value: isinstance(value, Mapping)), optional=True) for name in ("actor_state", "partner_state")),
    c.FactField("actor_age", c.Role.STATE, optional(lambda value: type(value) in (int, float) and value >= 0), optional=True),
    c.FactField("partner_age", c.Role.STATE, optional(lambda value: type(value) in (int, float) and value >= 0), optional=True),
    c.FactField("member_since", c.Role.WITNESS, lambda value: isinstance(value, Mapping), optional=True),
    *(c.FactField(name, c.Role.COUNTER, lambda value: type(value) is int and value >= 0, optional=True) for name in ("lacpdus_rx", "lacpdus_tx")),
)

ATTRIBUTES = tuple(
    c.Attribute(name, kind, domain, name)
    for name, kind, domain in (
        ("bundle", c.Kind.SCALAR, key_domain),
        ("mode", c.Kind.SCALAR, lambda value: value in MODES),
        ("members", c.Kind.SET, names),
        ("max_bundle", c.Kind.SCALAR, lambda value: type(value) is int and 1 <= value <= 8),
        ("fast_switchover", c.Kind.SCALAR, boolean),
        ("system_priority", c.Kind.SCALAR, number),
        ("actor_port_priority", c.Kind.SCALAR, number),
        ("rate", c.Kind.SCALAR, lambda value: value in {"fast", "slow"}),
    )
)
_MEMBER_READS = (SUMMARY_READ, PLATFORM_INTERFACES_READ)
_LACP_READS = _MEMBER_READS + (LACP_INTERNAL_READ,)
_PARTNER_READS = _LACP_READS + (LACP_NEIGHBOR_READ,)
KINDS = (
    c.ClaimKind("lag.member.present", _MEMBER_READS),
    c.ClaimKind("lag.member.mode", _LACP_READS),
    c.ClaimKind("lag.member.bundled", _LACP_READS, temporal=True),
    c.ClaimKind("lag.partner.in_sync", _PARTNER_READS, temporal=True),
    c.ClaimKind("lag.partner.consistent", _PARTNER_READS, temporal=True),
    c.ClaimKind("lag.bundle.members", (SUMMARY_READ,)),
    c.ClaimKind("lag.bundle.max_bundle", (SUMMARY_READ, PLATFORM_INTERFACES_READ), temporal=True),
    c.ClaimKind("lag.lacp.fast_switchover", (PLATFORM_INTERFACES_READ,)),
    c.ClaimKind("lag.lacp.system_priority", (SYS_ID_READ,)),
    c.ClaimKind("lag.lacp.port_priority", (LACP_INTERNAL_READ,)),
    c.ClaimKind("lag.lacp.rate", (LACP_INTERNAL_READ,)),
)


def rows_for(item):
    """Rebuild rows solely from sealed intent, including list-valued members."""
    expected, kind = item.expected, item.kind
    allowed = {
        "lag.member.present": {"bundle"},
        "lag.member.mode": {"mode"},
        "lag.member.bundled": {"mode"},
        "lag.partner.in_sync": set(),
        "lag.partner.consistent": set(),
        "lag.bundle.members": {"members"},
        "lag.bundle.max_bundle": {"max_bundle"},
        "lag.lacp.fast_switchover": {"fast_switchover"},
        "lag.lacp.system_priority": {"system_priority"},
        "lag.lacp.port_priority": {"actor_port_priority"},
        "lag.lacp.rate": {"rate"},
    }
    if kind not in allowed or set(expected) != allowed[kind]:
        raise ValueError("invalid LAG expectation fields")
    for name, value in expected.items():
        if not CATEGORY.attribute(name).domain(value):
            raise ValueError("invalid LAG expectation value")

    def row(field, value, *, temporal=False, conditional=None, detail=None):
        predicate = value if isinstance(value, c.OrderedEquals) else c.Equals(value)
        if conditional:
            predicate = c.Conditional(((c.FieldIn(conditional, {True}), predicate),))
        return c.Row(
            item.subject,
            field,
            predicate,
            c.Polarity.ASSERTED,
            "stable" if temporal else "point",
            c.evidence_ceiling(FIELDS, field),
            (f"lag / {field} (lacp_max_bundle, active_count, standby_count)"
             if field == "max_bundle_effective" else f"lag / {field}"),
            "CONVERGENCE_TIMEOUT" if temporal else "STATE_MISMATCH",
            detail or f"{item.peer} has a different {field}",
            missing_detail=f"{item.peer} is absent from the required LAG read",
        )

    if kind == "lag.member.present":
        return (row("bundle", expected["bundle"]), row("configured_bundle", expected["bundle"]))
    if kind == "lag.member.mode":
        return (row("mode", expected["mode"]),)
    if kind == "lag.member.bundled":
        static = expected["mode"] == "on"
        detail = f"{item.peer} is not statically bundled on this device; the far end is not proven" if static else f"{item.peer} did not bundle"
        result = [row("admin_down", False), row("member_state", "bundled", temporal=True, detail=detail)]
        if not static:
            result.extend(row(f"actor_{bit}", True, temporal=True) for bit in ("synchronization", "collecting", "distributing"))
        return tuple(result)
    if kind == "lag.partner.in_sync":
        return tuple(
            row(field, True, temporal=True, conditional="partner_fresh")
            for field in ("partner_fresh", "partner_synchronization", "partner_collecting", "partner_distributing")
        )
    if kind == "lag.partner.consistent":
        return (row("partner_consistent", True, temporal=True, conditional="multiple_bundled"),)
    if kind == "lag.bundle.members":
        return (row("members", c.OrderedEquals(tuple(sorted(expected["members"])))),)
    if kind == "lag.bundle.max_bundle":
        return (row("lacp_max_bundle", expected["max_bundle"]),
                row("max_bundle_effective", True, temporal=True,
                    detail=f"{item.peer} active_count or standby_count differs from the configured max_bundle"))
    if kind == "lag.lacp.fast_switchover":
        return (row("lacp_fast_switchover", expected["fast_switchover"]),)
    field = next(iter(expected))
    return (row(field, expected[field]),)


def omega(intents):
    derived = []
    for intent in intents:
        claims = []
        if intent.get("bundle") is not None:
            claims.append(("lag.member.present", {"bundle": intent.bundle}))
        if intent.get("mode") is not None:
            claims.extend((("lag.member.mode", {"mode": intent.mode}), ("lag.member.bundled", {"mode": intent.mode})))
            if intent.mode != "on":
                claims.append(("lag.partner.in_sync", {}))
        if intent.get("members") is not None:
            claims.append(("lag.bundle.members", {"members": sorted(intent.members)}))
        for attribute, suffix in (("system_priority", "system_priority"), ("actor_port_priority", "port_priority"), ("rate", "rate")):
            if intent.get(attribute) is not None:
                claims.append((f"lag.lacp.{suffix}", {attribute: intent.get(attribute)}))
        for attribute, kind in (("max_bundle", "lag.bundle.max_bundle"), ("fast_switchover", "lag.lacp.fast_switchover")):
            if intent.get(attribute) is not None:
                claims.append((kind, {attribute: intent.get(attribute)}))
        for kind, expected in claims:
            identifier = hashlib.sha256(repr((intent.device, intent.cell, kind, intent.peer)).encode()).hexdigest()[:16]
            item = Obligation(identifier, intent.device, kind, intent.peer, expected, cell=CELL, category="lag")
            derived.append(replace(item, rows=rows_for(item)))
    groups = {}
    for intent in intents:
        if intent.get("bundle") and intent.get("mode") in {"active", "passive"}:
            groups.setdefault((intent.device, intent.bundle), set()).add(intent.peer)
    for (device, bundle), members in groups.items():
        if len(members) >= 2:
            kind = "lag.partner.consistent"
            identifier = hashlib.sha256(repr((device, CELL, kind, bundle)).encode()).hexdigest()[:16]
            item = Obligation(identifier, device, kind, bundle, {}, cell=CELL, category="lag")
            derived.append(replace(item, rows=rows_for(item)))
    return derived


def _same_interface(printed, canonical):
    if printed == canonical:
        return True
    for platform in packs.supported_platforms():
        try:
            if interfaces.canonical(platform, printed) == canonical:
                return True
        except interfaces.InterfaceNameError:
            continue
    return False


def _parts_for(key, unreadable):
    fields = {}
    for read_id, parts in unreadable.items():
        for part in parts:
            if part.key != key and not (read_id == PLATFORM_INTERFACES_READ and _same_interface(part.key, key)):
                continue
            if read_id == PLATFORM_INTERFACES_READ:
                mapping = {"admin_down": {"admin_down"}, "channel_group": {"configured_bundle", "mode", "mode_source"}, "channel_mode": {"mode", "mode_source"}}
                mapping.update({"lacp_max_bundle": {"lacp_max_bundle", "max_bundle_effective"},
                                "lacp_fast_switchover": {"lacp_fast_switchover"}})
                fields.update({target: part.reason for source in (part.fields or mapping) for target in mapping.get(source, ())})
            else:
                fields.update({field: part.reason for field in (part.fields or {"*"})})
    return fields


def _member(name, summary, internal, neighbor, config, values, unreadable, bundle_members_mode=None, bundle_member=None):
    """Join only fields that the source read actually supplied."""
    gap = _parts_for(name, unreadable)
    member = summary.get("members", {}).get(name, {})
    actor = internal.get(name, {})
    peer = neighbor.get(name, {})
    # EOS uses listed/actor_state and a peer bundle; IOS uses state/group.
    listed_shape = "listed" in member or "actor_state" in actor or "bundle" in peer
    data = {"key": name, "present": True, "kind": "member"}
    if member:
        data["bundle"] = member["bundle"]
        if "member_state" in member:
            data["member_state"] = member["member_state"]
        elif "listed" in member:
            data["member_state"] = "bundled" if member["listed"] == "active" else "inactive"
        for source, target in (("raw_member_state", "raw_member_state"), ("raw_reason", "raw_reason"), ("raw_lacp_mode", "raw_mode")):
            if source in member:
                data[target] = member[source]
    if config is not None:
        data["admin_down"] = config["admin_down"]
        group = config["channel_group"]
        data["configured_bundle"] = (("Port-Channel" if listed_shape else "Port-channel") + str(group)) if group else None
    config_mode = None
    if config is not None and config["channel_group"] is not None and "mode" not in gap:
        config_mode = config["channel_mode"] or "on"
        if config_mode not in MODES:
            gap.update({"mode": "unknown_word", "mode_source": "unknown_word"})
            config_mode = None
    state = actor.get("actor_state" if listed_shape else "state")
    if state is not None:
        data["actor_state"] = state
        data.update({f"actor_{bit}": value for bit, value in state.items()})
        data["rate"] = "fast" if state["timeout"] else "slow"
        data["actor_port_priority"] = actor["actor_port_priority" if listed_shape else "port_priority"]
        data["actor_oper_key"] = actor["actor_oper_key" if listed_shape else "oper_key"]
    if "mode" not in gap:
        sources = []
        if member.get("summary_mode") is not None:
            sources.append((SUMMARY_READ, member["summary_mode"]))
        if state is not None:
            sources.append((LACP_INTERNAL_READ, "active" if state["activity"] else "passive"))
        if config_mode is not None:
            sources.append((PLATFORM_INTERFACES_READ, config_mode))
        if bundle_members_mode is not None:
            sources.append((BUNDLE_MEMBERS_READ, bundle_members_mode))
        if sources:
            if any(mode != sources[0][1] for source, mode in sources):
                gap.update({"mode": MODE_SOURCES_DISAGREE, "mode_source": MODE_SOURCES_DISAGREE})
            else:
                data["mode_source"], data["mode"] = sources[0]
    if bundle_member is not None and bundle_member["bundled"] != (member.get("member_state") == "bundled"):
        gap.setdefault("member_state", SOURCES_DISAGREE)
    if LACP_NEIGHBOR_READ in values:
        data.update({field: peer.get(field) for field in PARTNER_FIELDS})
        partner = data.get("partner_state")
        fresh = bool(state and partner and not partner["defaulted"] and not partner["expired"])
        if listed_shape:
            fresh = fresh and member.get("listed") == "active" and bool(peer)
        else:
            if peer and "partner_age" not in peer and not peer.get("partner_cleared"):
                gap["partner_fresh"] = gap.get("partner_age", "field_unreadable")
            period = 1 if state and state["timeout"] else 30
            fresh = fresh and not peer.get("partner_cleared") and peer.get("partner_age", float("inf")) <= 3 * period
        data["partner_fresh"] = bool(fresh)
        data.update({f"partner_{bit}": partner[bit] if partner is not None else None for bit in STATE_BITS})
        for source in ("partner_state", "partner_age", "actor_state", "*"):
            if source in gap:
                gap["partner_fresh"] = gap[source]
                break
    epoch = member.get("time_became_active")
    if epoch and not epoch["never"]:
        data["member_since"] = {
            "seconds": None,
            "semantics": "since_became_active",
            "granularity_seconds": None,
            "certified": False,
            "basis": "eos_epoch_without_clock",
            "transition_epoch": epoch["epoch"],
        }
    counters = values.get(COUNTERS_READ, {}).get(name, {})
    for source, target in (("lacpdus_received", "lacpdus_rx"), ("lacpdus_sent", "lacpdus_tx")):
        if source in counters:
            data[target] = counters[source]
    data = {key: value for key, value in data.items() if key in {field.name for field in FIELDS}}
    return data, gap


def decode(device, values, cell=CELL, *, unreadable):
    bundle_reads = {}
    for reference, value in getattr(values, "instances", {}).items():
        instance = values.reads[reference]
        if instance.read_id == BUNDLE_MEMBERS_READ:
            bundle_reads[instance.parameters["bundle"]] = value
    if hasattr(unreadable, "instances"):
        grouped = {}
        for reference, parts in unreadable.instances.items():
            grouped.setdefault(unreadable.reads[reference].read_id, []).extend(parts)
        unreadable = grouped
    summary = values.get(SUMMARY_READ, {})
    internal = values.get(LACP_INTERNAL_READ, {})
    neighbor = values.get(LACP_NEIGHBOR_READ, {})
    configs = values.get(PLATFORM_INTERFACES_READ, {})
    members = {}
    for name in set(summary.get("members", {})) | set(internal) | set(neighbor):
        matching = [record for printed, record in configs.items() if _same_interface(printed, name)]
        if len(matching) > 1:
            raise ValueError("interface configuration has duplicate canonical keys")
        bundle = summary.get("members", {}).get(name, {}).get("bundle")
        bundle_member = bundle_reads.get(bundle, {}).get("members", {}).get(name)
        members[name] = _member(name, summary, internal, neighbor, matching[0] if matching else None, values, unreadable,
                                bundle_member.get("lacp_mode") if bundle_member else None, bundle_member)
    records = []
    for name, (data, gap) in sorted(members.items()):
        records.append(c.FactRecord(c.SubjectKey(device, cell, name), FIELDS, data, frozenset(gap), gap))
    for name, bundle in summary.get("bundles", {}).items():
        gap = _parts_for(name, unreadable)
        listed = [members[member] for member in bundle["members"] if member in members]
        active = [data for data, _fields in listed if data.get("member_state") == "bundled"]
        data = {
            "key": name,
            "present": True,
            "kind": "bundle",
            "members": sorted(bundle["members"]),
            "active_count": len(active),
            "standby_count": sum(data.get("member_state") == "hot_standby" for data, _fields in listed),
            "multiple_bundled": len(active) >= 2,
            "partner_consistent": None,
        }
        data.update({field: bundle[field] for field in ("oper_up", "layer", "protocol", "min_links") if field in bundle})
        if len(active) >= 2:
            data["partner_consistent"] = (
                all(member.get("partner_fresh") is True for member in active)
                and len({(tuple(member.get("partner_system") or ()), member.get("partner_oper_key")) for member in active}) == 1
            )
        else:
            gap.setdefault("partner_consistent", "field_unreadable")
        if any(set(fields).intersection({"*", "member_state"}) for _data, fields in listed) or "members" in gap:
            for field in ("active_count", "standby_count", "multiple_bundled", "partner_consistent"):
                gap.setdefault(field, "field_unreadable")
        if LACP_NEIGHBOR_READ not in values or any(
            set(fields).intersection({"*", "partner_fresh", "partner_system", "partner_oper_key"}) for _data, fields in listed
        ):
            gap.setdefault("partner_consistent", "field_unreadable")
        matching = [record for printed, record in configs.items() if _same_interface(printed, name)]
        if len(matching) > 1:
            raise ValueError("interface configuration has duplicate canonical keys")
        if matching:
            config = matching[0]
            data.update({field: config[field] for field in ("lacp_max_bundle", "lacp_fast_switchover")})
            k = config["lacp_max_bundle"]
            n = len(bundle_reads[name]["configured"]) if name in bundle_reads else len(bundle["members"])
            data["max_bundle_effective"] = (
                k is not None and data["active_count"] == min(k, n)
                and data["standby_count"] == n - min(k, n))
        else:
            for field in ("lacp_max_bundle", "lacp_fast_switchover", "max_bundle_effective"):
                gap.setdefault(field, "field_unreadable")
        for source in ("lacp_max_bundle", "active_count", "standby_count", "*"):
            if source in gap:
                gap.setdefault("max_bundle_effective", gap[source])
                break
        records.append(c.FactRecord(c.SubjectKey(device, cell, name), FIELDS, data, frozenset(gap), gap))
    # A configuration-only bundle claim has no summary dependency.
    platforms = sorted({read.platform for read in getattr(values, "reads", {}).values()}) or packs.supported_platforms()
    for printed, config in configs.items():
        if any(record.values.get("kind") == "bundle" and _same_interface(printed, record.subject.key) for record in records):
            continue
        names = []
        for platform in platforms:
            try:
                names.append(interfaces.canonical(platform, printed))
            except interfaces.InterfaceNameError:
                continue
        # The device prints its own canonical spelling; prefer it over another platform's.
        name = printed if printed in names else next(iter(names), "")
        if name.startswith(("Port-channel", "Port-Channel")):
            data = {"key": name, "present": True, "kind": "bundle",
                    **{field: config[field] for field in ("lacp_max_bundle", "lacp_fast_switchover")}}
            gap = _parts_for(name, unreadable)
            records.append(c.FactRecord(c.SubjectKey(device, cell, name), FIELDS, data, frozenset(gap), gap))
    if SYS_ID_READ in values:
        system = values[SYS_ID_READ]
        records.append(
            c.FactRecord(
                c.SubjectKey(device, cell, "system"),
                FIELDS,
                {"key": "system", "present": True, "kind": "system", "system_priority": system["system_priority"], "system_mac": system["system_mac"]},
            )
        )
    return c.FamilyFacts(tuple(records))


CATEGORY = c.Category(
    "lag",
    (),
    ATTRIBUTES,
    FIELDS,
    KINDS,
    omega,
    rows_for,
    decode,
    lambda cell: "EtherChannel and LACP on this device",
    key_domain,
    c.PreservationSpec(
        c.Health("member_state", c.Conditional(((c.FieldIn("admin_down", {False}), c.Equals("bundled")),))),
        "member_since",
        lambda cell, count=None: "bundle members healthy at read",
        population=(c.FieldIn("kind", {"member"}),),
    ),
)


PROOF_RECIPE_VERSION = "lag.v1"
PROOF_RECIPES = (
    Recipe("lag.member.present", "lag", {"lag.member.present"}, "bundle", "equals"),
    Recipe("lag.member.mode", "lag", {"lag.member.mode"}, "mode", "equals"),
    Recipe("lag.bundle.member", "lag", {"lag.bundle.members"}, "members", "member", exact_kind=True),
    Recipe("lag.bundle.members", "lag", {"lag.bundle.members"}, "members", "exact", exact_kind=True),
    Recipe("lag.bundle.max_bundle", "lag", {"lag.bundle.max_bundle"}, "max_bundle", "equals",
           row_field="lacp_max_bundle"),
    Recipe("lag.lacp.fast_switchover", "lag", {"lag.lacp.fast_switchover"}, "fast_switchover", "equals",
           row_field="lacp_fast_switchover"),
    Recipe("lag.lacp.port_priority", "lag", {"lag.lacp.port_priority"}, "actor_port_priority", "equals"),
    Recipe("lag.lacp.rate", "lag", {"lag.lacp.rate"}, "rate", "equals"),
    Recipe("lag.lacp.system_priority", "lag", {"lag.lacp.system_priority"}, "system_priority", "equals"),
)
