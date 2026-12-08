# SPDX-License-Identifier: GPL-3.0-or-later
"""Access-list presence and ordered configuration claims."""
from __future__ import annotations

import hashlib
from collections.abc import Mapping
from dataclasses import replace

from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
from ansible_collections.converg.verify.plugins.plugin_utils.proof import Recipe, same

PRESENT = "acl.list.present"
ORDERED = "acl.entries.ordered"
EXACT = "acl.entries.exact"
LIST = "acl.list"
CONFIG = "acl.config"
CELLS = tuple(c.Cell.from_dict({"afi": afi}) for afi in ("ipv4", "ipv6"))


def key_domain(value) -> bool:
    """Accept a plain list name or a declared non-IP list prefix and name."""
    if not isinstance(value, str):
        return False
    words = value.split(" ")
    return (len(words) == 1 or len(words) == 2 and words[0] in ("reflexive", "role", "mac")) and bool(words[-1]) and not any(
        char.isspace() or ord(char) < 33 for char in words[-1])


def json_value(value):
    """Make parser values JSON-native without changing canonical entry meaning."""
    if isinstance(value, Mapping):
        return {str(key): json_value(item) for key, item in value.items()}
    if isinstance(value, (set, frozenset)):
        return [json_value(item) for item in sorted(value)]
    if isinstance(value, (tuple, list)):
        return [json_value(item) for item in value]
    return value


def entries_domain(value):
    """Canonical entries carry scalar leaves and bounded nested sequences."""
    def leaf(item, depth=0):
        if item is None or isinstance(item, (str, int, bool)):
            return True
        return isinstance(item, (list, tuple)) and depth < 3 and all(leaf(child, depth + 1) for child in item)

    return isinstance(value, (list, tuple)) and all(
        isinstance(entry, Mapping) and entry.get("kind") in ("entry", "remark")
        and all(isinstance(key, str) and leaf(item) for key, item in entry.items())
        for entry in value)


def _boolean(value):
    return isinstance(value, bool)


def _type(value):
    return value is None or value in ("standard", "extended")


def _mapping(value):
    return isinstance(value, Mapping)


def resolved_domain(value):
    return value is None or entries_domain(value)


def sequence_positions(value):
    return isinstance(value, (list, tuple)) and all(
        isinstance(item, Mapping) and set(item) == {"index", "seq"}
        and all(isinstance(number, int) and not isinstance(number, bool) and number >= 0 for number in item.values())
        for item in value)


FIELDS = (
    c.FactField("key", c.Role.KEY, key_domain),
    c.FactField("present", c.Role.CONFIG, _boolean),
    c.FactField("kind", c.Role.CONFIG, values=frozenset({"ip", "reflexive", "role_based", "mac"})),
    c.FactField("type", c.Role.CONFIG, _type, optional=True),
    c.FactField("entries", c.Role.CONFIG, entries_domain, optional=True),
    c.FactField("system", c.Role.CONFIG, _boolean),
    c.FactField("hits", c.Role.COUNTER, _mapping, optional=True),
    c.FactField("implicit_deny", c.Role.CONFIG, _boolean, optional=True),
    c.FactField("resolved_entries", c.Role.CONFIG, resolved_domain, optional=True),
    c.FactField("entries_without_sequence", c.Role.CONFIG, entries_domain, optional=True),
    c.FactField("sequence_positions", c.Role.CONFIG, sequence_positions, optional=True),
    c.FactField("time_range_state", c.Role.CONFIG, _mapping, optional=True),
    c.FactField("raw", c.Role.CONFIG, _mapping, optional=True),
    c.FactField("raw_filter_ip", c.Role.CONFIG, _mapping, optional=True),
)
ATTRIBUTES = (
    c.Attribute("present", c.Kind.PRESENCE, _boolean, "boolean"),
    c.Attribute("type", c.Kind.SCALAR, _type, "ACL type"),
    c.Attribute("entries", c.Kind.SEQUENCE, entries_domain, "ordered ACL entries"),
)


def rows_for(item):
    expected = item.expected
    if item.kind == PRESENT:
        if set(expected) - {"type"} or ("type" in expected and not _type(expected["type"])):
            raise ValueError("invalid ACL presence expectation")
        values = [("present", c.Equals(True))]
        if "type" in expected:
            values.append(("type", c.Equals(expected["type"])))
    elif item.kind in (ORDERED, EXACT):
        if set(expected) != {"entries"} or not entries_domain(expected["entries"]):
            raise ValueError("invalid ACL entry expectation")
        if item.kind == EXACT and any("seq" not in entry for entry in expected["entries"]):
            # Unexpressed device-assigned sequence numbers are not configuration intent.
            unsequenced = tuple({key: value for key, value in entry.items() if key != "seq"}
                                for entry in expected["entries"])
            positions = tuple({"index": index, "seq": entry["seq"]}
                              for index, entry in enumerate(expected["entries"]) if "seq" in entry)
            values = [("entries_without_sequence", c.OrderedEquals(unsequenced))]
            if positions:
                values.append(("sequence_positions", c.OrderedSubsequence(positions, partial=True)))
        else:
            expectation = (c.OrderedEquals(tuple(expected["entries"])) if item.kind == EXACT
                           else c.OrderedSubsequence(tuple(expected["entries"]), partial=True))
            values = [("entries", expectation)]
    else:
        raise ValueError("unknown ACL claim kind")
    return tuple(c.Row(item.subject, field, expectation, c.Polarity.ASSERTED, "point", "point",
                       f"{LIST} / {field}", "STATE_MISMATCH",
                       f"ACL {item.peer} {field} differ from the expressed list; a claimed remark may differ",
                       missing_code="STATE_MISMATCH",
                       missing_detail=f"ACL {item.peer} is absent from the access-list read")
                 for field, expectation in values)


def omega(intents):
    from ansible_collections.converg.verify.plugins.plugin_utils.records import Obligation

    result = []
    for intent in intents:
        values = {assertion.attribute: assertion.value for assertion in intent.assertions}
        claims = [(PRESENT, {"type": values["type"]} if "type" in values else {})]
        if "entries" in values:
            claims.append((EXACT if intent.state == "replaced" else ORDERED,
                           {"entries": json_value(values["entries"])}))
        for kind, expected in claims:
            identity = repr((intent.device, intent.cell.dimensions, intent.peer, kind)).encode()
            item = Obligation(hashlib.sha256(identity).hexdigest()[:16], intent.device, kind,
                              intent.peer, expected, category="acl", cell=intent.cell)
            result.append(replace(item, rows=rows_for(item)))
    return result


def decode(device, values, cell, *, unreadable):

    lists = values[LIST]
    if CONFIG in values:
        absent_parts = {part.key for part in unreadable.get(LIST, ()) if part.fields is None}
        config = {key: value for key, value in values[CONFIG][cell.to_dict()["afi"]].items() if key not in absent_parts}
        lists = join_config(lists, config)
    names = {field.name for field in FIELDS}
    records = []
    for key, value in lists.items():
        record = {name: json_value(value[name]) for name in names if name in value}
        if "entries" in record:
            record["entries_without_sequence"] = [{name: item for name, item in entry.items() if name != "seq"}
                                                  for entry in record["entries"]]
            record["sequence_positions"] = [{"index": index, "seq": entry["seq"]}
                                            for index, entry in enumerate(record["entries"]) if "seq" in entry]
        gaps = {field: part.reason for part in unreadable.get(LIST, ())
                if part.key == key and (part.fields is None or "entries" in part.fields)
                for field in ("entries_without_sequence", "sequence_positions")}
        records.append(c.FactRecord(c.SubjectKey(device, cell, key), FIELDS, record, frozenset(gaps), gaps))
    return c.FamilyFacts(tuple(records))


def describe(cell):
    return f"access-list intent in {cell.to_dict()['afi']}"


def describe_preservation(cell, count=None):
    # Compared only with a baseline. Entries compare with their sequence numbers, so a
    # resequenced list is a change. System lists are outside the population, and a list
    # created during the window has no baseline value, so neither is compared; the text names
    # both exclusions. The bounded summary drops whole clauses when the line is too long.
    return (f"{cell.to_dict()['afi']} access lists have no state; user lists must keep entries and sequence numbers "
            "unless the play sets them"
            "; system lists are not compared"
            "; lists created during the change are not compared")


CATEGORY = c.Category(
    name="acl", cells=("afi",), attributes=ATTRIBUTES, fields=FIELDS,
    kinds=tuple(c.ClaimKind(kind, (LIST,)) for kind in (PRESENT, ORDERED, EXACT)),
    omega=omega, rows=rows_for, decode=decode, describe=describe, key_domain=key_domain,
    preservation=c.PreservationSpec(c.Health("present", c.Equals(True)), None, describe_preservation,
                                    population=(c.FieldIn("system", {False}),), kept=("entries",)),
    creatable=True,
)


def join_config(lists: Mapping[str, dict], config: Mapping[str, dict]) -> dict[str, dict]:
    """Join one family's list read with its configuration read (`parse_config[family]`).

    Each entry gains `remarks`, the remark digests projected with its sequence, as ios_acls
    expresses them; a remark whose sequence has no entry stays on the list record as
    `orphan_remarks`. An IP list the list read prints and the configuration does not hold
    is device-generated: `system` becomes true (rule (e); P-I8b certifies it with
    `meraki-fqdn-dns`). A configured list the list read does not print refuses the
    join: the reads disagree. Reflexive lists are never in the configuration.
    """
    joined: dict[str, dict] = {}
    for key, record in lists.items():
        record = dict(record)
        held = config.get(key)
        if held is None:
            if record["kind"] == "ip":
                record["system"] = True
            joined[key] = record
            continue
        remarks = dict(held["remarks"])
        if "entries" in record:
            entries = []
            for entry in record["entries"]:
                texts = remarks.pop(str(entry.get("seq")), None)
                entries.append(entry if texts is None else {**entry, "remarks": texts})
            record["entries"] = tuple(entries)
        record["orphan_remarks"] = remarks
        joined[key] = record
    missing = sorted(set(config) - set(lists))
    if missing:
        raise ValueError(f"ACL configuration: the configuration holds {', '.join(missing)}, "
                         "which the list read does not print")
    return joined


def required_proof_fields(record, item):
    if record["attribute"] != "entries" or item.kind not in (EXACT, ORDERED):
        return None
    entries = item.expected["entries"]
    if item.kind == ORDERED or all("seq" in entry for entry in entries):
        return ("entries",)
    value = record["value"]
    needs_sequence = (any("seq" in entry for entry in value) if record["component"] == {"exact": True}
                      else "seq" in value)
    return ("entries_without_sequence", "sequence_positions") if needs_sequence else ("entries_without_sequence",)


def _sequence_support(record, subject, item, row):
    if not isinstance(row, c.Row) or row.evidence is not None:
        return False
    desired = item.expected["entries"]
    exact = record["component"] == {"exact": True}
    if exact:
        if item.kind != EXACT or not same(desired, record["value"]):
            return False
    else:
        position = (record.get("live_component") or record["component"] or {}).get("position")
        if (type(position) is not int or not 0 <= position < len(desired)  # pylint: disable=unidiomatic-typecheck
                or not same(desired[position], record["value"])):
            return False
    if row.field == "entries":
        return ((isinstance(row.expected, c.OrderedEquals) if item.kind == EXACT else
                 isinstance(row.expected, c.OrderedSubsequence) and row.expected.partial)
                and same(row.expected.items, desired))
    if item.kind != EXACT:
        return False
    if row.field == "entries_without_sequence":
        stripped = [{key: value for key, value in entry.items() if key != "seq"} for entry in desired]
        return isinstance(row.expected, c.OrderedEquals) and same(row.expected.items, stripped)
    positions = [{"index": index, "seq": entry["seq"]} for index, entry in enumerate(desired) if "seq" in entry]
    return (row.field == "sequence_positions" and isinstance(row.expected, c.OrderedSubsequence)
            and row.expected.partial and same(row.expected.items, positions))


PROOF_RECIPE_VERSION = "acl.v1"
PROOF_RECIPES = (
    Recipe("acl.present", "acl", {PRESENT}, "present", "equals"),
    Recipe("acl.type", "acl", {PRESENT}, "type", "equals"),
    *(Recipe("acl." + field, "acl", {EXACT, ORDERED}, "entries", "typed", row_field=field, row_check=_sequence_support)
      for field in ("entries", "entries_without_sequence", "sequence_positions")),
)
