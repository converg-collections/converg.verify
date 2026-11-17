"""Find coverage rows that say `verified` with no obligation behind them.

Two rules are checked on a built plan. Each violation is a plain dictionary with a `rule`.

`floor`: a task whose coverage has at least one `verified` row must have at least one
obligation on its own device in its adapter's category.

`leaf`, for BGP tasks: every `verified` row must have positive support in the plan's final
obligations, by this table. Support is a proof row of an obligation of the named kind: the
obligation is about that subject (device, cell and peer), and one of its rows has the same
subject, the named field, an `Equals` predicate with the named value, `asserted` polarity and,
for a session state, the named temporal requirement. The row must read its own subject's
record: a row with an evidence reference, which reads another record or field, is never
support. An obligation's kind, peer or expected values are never support by themselves. Being listed in the `named` set of an absence claim is
never support.

- A neighbor entry's address (`neighbor_address`, or `peer` in an address family entry): a
  positive claim kind (configured, activated, not activated, established, admin down) with a
  row on `remote_as`, `state` or `activated`. Each of those rows reads the neighbor's own
  record, so it holds only while the neighbor is configured. An absence claim never counts.
- `remote_as` of a neighbor entry: a positive claim kind with a `remote_as` row of that number.
- `shutdown` or `shutdown.set`: true needs `SESSION_ADMIN_DOWN` with a `state` row of
  `Idle (Admin)` over `samples`, with no witness and the `points` ceiling; false needs `SESSION_ESTABLISHED` with a `state` row of
  `Established` over `stable`, with the `age` witness and the `interval` ceiling. On IOS, false also needs `NEIGHBOR_NO_SHUTDOWN_LINE` with a
  `shutdown_line` row of `none` at a `point`: the session can stay Established while a graceful
  line the module sent nothing for still runs its timer. On IOS, both of those claims must also
  read the neighbor detail (`bgp.neighbor_detail`, sealed for that neighbor) and carry its two
  guards at a `point`: a `graceful_timer` row of `none`, and a `detail_state` row of `Established`
  on the session claim or of one of `Established` and `Idle` on the no-shutdown-line claim. The
  running configuration prints nothing while a graceful timer runs, and the reads of one round are
  not taken at one instant.
- `activate`: true needs `NEIGHBOR_ACTIVATED`, false needs `NEIGHBOR_NOT_ACTIVATED`, each with an
  `activated` row of that value.
- `config.as_number`: `PROCESS_PRESENT` on the device with a `local_as` row of that number.
- A family selector (`afi`, `safi`, `vrf` of an address family entry): a verified leaf of a
  neighbor entry of that same family that has support by its own recipe. The product judges
  each family by its own claims too.
- A VRF list entry's name (`config.vrfs[N].vrf`): a verified leaf of a neighbor entry inside
  that VRF entry that has support, or a `PROCESS_PRESENT` claim in that VRF's cell on the device
  with a `local_as` row of the task's AS. The entry's VRF is the one the stored `vrf_entries`
  give for its path; without them, or when that mapping names a slot the task did not write or
  leaves a VRF neighbor without its own entry of the same name, the name is `cannot_check`
  whatever its neighbors say, and so is every leaf of a neighbor stored with a VRF. A
  supporting neighbor must be in the entry's own cell. The product keeps the name
  verified while the run claims anything in the cell, and any neighbor claim in a cell brings
  the process claim of that cell with it.
- `state` and the task row: another verified leaf of the same task that has support. They never
  count each other or themselves.
- Any other verified BGP leaf: `no_recipe`. A leaf whose value or cell the stored fields do not
  hold: `cannot_check`.

`origin`: every coverage row of a task names the stored task's host and action. A row that
names another device or action is reported and never counted as a row of that task. When no
stored record names both, every row of the task is reported as `cannot_check`: no row stands in
for the record.

`record`: two stored records with the same sequence are reported. Neither is taken as the task's
record, so the task's rows are `cannot_check` too.

The rule reads only the stored task fields and the final obligations. It does not use the
adapters, the row factory or the code that labels coverage, so it checks that code from outside.

Each finding also records `derivation`: `product` when the plan was built with the product's
own derivation, `replaced` when a test had replaced `obligations.derive` or an entry of
`categories.REGISTRY` (or added one) at the time the plan was built. A plan built with
hand-made obligations says nothing about the product's labels.
"""
from __future__ import annotations

import json
import re
from collections.abc import Mapping

from ansible_collections.converg.verify.plugins.plugin_utils import (
    bindings,
    categories,
    obligations,
)
from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
from ansible_collections.converg.verify.plugins.plugin_utils import coverage as coverage_record

# The product's derivation as this module found it at import, before any test replaced it.
_PRODUCT_DERIVE = obligations.derive
_PRODUCT_REGISTRY = dict(categories.REGISTRY)

BGP = "bgp"
PROCESS_PRESENT = "bgp.process.present"
CONFIGURED = "bgp.neighbor.configured"
ACTIVATED, NOT_ACTIVATED = "bgp.neighbor.activated", "bgp.neighbor.not_activated"
ESTABLISHED, ADMIN_DOWN = "bgp.session.established", "bgp.session.admin_down"
NO_SHUTDOWN_LINE = "bgp.neighbor.no_shutdown_line"
DETAIL_READ = "bgp.neighbor_detail"
# The detail state each IOS claim needs beside its timer guard.
DETAIL_STATES = {ESTABLISHED: c.Equals("Established"), NO_SHUTDOWN_LINE: c.OneOf(frozenset({"Established", "Idle"}))}
# The claim kinds that say a neighbor is configured. Absence kinds are never among them.
POSITIVE = frozenset({CONFIGURED, ACTIVATED, NOT_ACTIVATED, ESTABLISHED, ADMIN_DOWN})
# The neighbor record fields a positive proof row reads.
PRESENCE_FIELDS = frozenset({"remote_as", "state", "activated"})
# The state each shutdown value claims, with its claim kind and temporal requirement.
SESSION = {True: (ADMIN_DOWN, "Idle (Admin)", "samples"), False: (ESTABLISHED, "Established", "stable")}
# An Established proof holds over an interval only with the age witness and the interval ceiling.
STABLE_PROOF = ("age", "interval")
# An admin-down proof is sampled state: no witness, and the `points` ceiling.
SAMPLED_PROOF = (None, "points")
# The neighbor list key of each BGP global action, and the address family actions.
GLOBAL_KEYS = {"cisco.ios.ios_bgp_global": "neighbors", "arista.eos.eos_bgp_global": "neighbor"}
# The global actions whose shutdown false also needs the configuration to show no shutdown line.
LINE_CHECKED = frozenset({"cisco.ios.ios_bgp_global"})
FAMILY_ACTIONS = frozenset({"arista.eos.eos_bgp_address_family"})
_IPV4 = re.compile(r"\d{1,3}(?:\.\d{1,3}){3}")


def _categories():
    return {action: binding.category for binding in bindings.declared() for action in binding.adapters}


def _origin(record):
    """The (device, action) a stored task's coverage rows must name, or None when the record does not say both."""
    if not isinstance(record, Mapping) or not isinstance(record.get("host"), str) or "action" not in record:
        return None
    action = record["action"]
    return record["host"], action if coverage_record.spellable_action(action) else None


def _tasks(plan, records=None):
    """Each task of the plan's coverage: sequence to (device, action, verified paths), and origin findings.

    A task's device and action are the stored record's. When no single record names both, no row of
    the task can be checked: each row is an origin finding that needs `cannot_check`, and the task is
    left out. A row that names another device or action is an origin finding and is not a row of that task.
    """
    tasks, origin = {}, []
    for item in plan.coverage:
        expected = _origin((records or {}).get(item["sequence"]))
        if expected is None:
            origin.append({"rule": "origin", "sequence": item["sequence"], "action": item["action"],
                           "device": item["device"], "paths": [item["path"]], "needs": "cannot_check", "stored": None})
            continue
        device, action, verified = tasks.setdefault(item["sequence"], (*expected, []))
        if (item["device"], item["action"]) != (device, action):
            origin.append({"rule": "origin", "sequence": item["sequence"], "action": item["action"],
                           "device": item["device"], "paths": [item["path"]],
                           "needs": "origin", "stored": [device, action]})
            continue
        if item["disposition"] == "verified":
            verified.append(item["path"])
    return tasks, origin


def _records(task_records):
    """Each stored record by its sequence. A sequence two records share keeps neither."""
    found, shared = {}, set()
    for record in task_records or ():
        if isinstance(record, Mapping):
            shared |= {record.get("sequence")} if record.get("sequence") in found else set()
            found[record.get("sequence")] = record
    return {sequence: record for sequence, record in found.items() if sequence not in shared}


def record_violations(task_records):
    """Each sequence that two or more stored records share: neither record can be told to be the task's."""
    sequences = [record.get("sequence") for record in task_records or () if isinstance(record, Mapping)]
    return [{"rule": "record", "sequence": sequence, "paths": [None], "needs": "duplicate_sequence"}
            for sequence in dict.fromkeys(sequences) if sequences.count(sequence) > 1]


def _sorted_paths(paths):
    return sorted(paths, key=lambda path: (path is not None, path))


def floor_violations(plan, task_records=None):
    """Each task with a verified row and no obligation on its device in its adapter's category."""
    categories, problems = _categories(), sorted({code for code, _detail in plan.problems})
    found = []
    for sequence, (device, action, verified) in sorted(_tasks(plan, _records(task_records))[0].items()):
        if not verified:
            continue
        category = categories.get(action)
        if any(item.device == device and item.category == category for item in plan.obligations):
            continue
        found.append({"rule": "floor", "sequence": sequence, "action": action, "device": device,
                      "category": category, "paths": _sorted_paths(verified), "problems": problems})
    return found


def _cell(vrf, afi="ipv4", safi="unicast"):
    return c.Cell.from_dict({"vrf": vrf or "default", "afi": afi, "safi": safi or "unicast"})


def _asn(value):
    """The AS number a stored value spells, or None when it spells none."""
    if isinstance(value, bool) or value is None:
        return None
    text = str(value).strip()
    if re.fullmatch(r"\d+", text):
        return int(text)
    if re.fullmatch(r"\d+\.\d+", text):
        high, low = (int(part) for part in text.split("."))
        return high * 65536 + low
    return None


def _address(value):
    return value if isinstance(value, str) and (_IPV4.fullmatch(value) or ":" in value) else None


def _global_entries(fields, key, written=()):
    """Each neighbor entry path with (cell, peer, entry); each stored VRF list entry path with its cell.

    The VRF mapping is used only when it is as extraction writes it: each path appears once and is a
    VRF entry whose name leaf the task wrote (`written` holds the task's coverage paths), the entries
    name exactly the stored VRF names, and each neighbor stored with a VRF sits under a mapped path of
    the same name. Otherwise no entry has a known cell.
    """
    entries, vrfs = {}, {}
    stored = [(entry.get("path"), entry.get("vrf")) if isinstance(entry, Mapping) else (None, None)
              for entry in fields.get("vrf_entries") or ()]
    # Ownership is checked on the list itself: a lookup built first would keep only the last of two entries.
    paths = [path for path, _vrf in stored]
    declared = fields.get("vrfs")
    owned = (all(isinstance(path, str) and isinstance(vrf, str) for path, vrf in stored)
             # An empty name is no admitted VRF name; `_cell` would read it as the default VRF.
             and "" not in {vrf for _path, vrf in stored}
             and len(set(paths)) == len(paths)
             and (("vrfs" not in fields and "vrf_entries" not in fields) or (
                 isinstance(declared, (list, tuple))
                 # Each declared name must be non-empty text before it goes into a set.
                 and all(isinstance(name, str) and name != "" for name in declared)
                 and {vrf for _path, vrf in stored} == set(declared))))
    # An unowned list maps no path, so every neighbor stored with a VRF fails the check below.
    for path, vrf in stored if owned else ():
        vrfs[path] = _cell(vrf)
    names = {path: cell.to_dict()["vrf"] for path, cell in vrfs.items()}
    written = set(written) | {path for path in fields.get("leaf_paths") or () if isinstance(path, str)}
    owners = [(re.fullmatch(r"(config\.vrfs\[\d+\])\.[a-z_]+\[\d+\]", str(neighbor.get("path"))), neighbor.get("vrf"))
              for neighbor in fields.get("neighbors") or () if isinstance(neighbor, Mapping) and "vrf" in neighbor]
    valid = not (any(f"{path}.vrf" not in written for path in names) or any(
        match is None or names.get(match.group(1)) != vrf for match, vrf in owners))
    for index, neighbor in enumerate(fields.get("neighbors") or ()):
        if not isinstance(neighbor, Mapping):
            continue
        path = neighbor.get("path", f"config.{key}[{index}]")
        # A neighbor stored with a VRF has no known cell when the mapping is rejected or missing.
        peer = _address(neighbor.get("neighbor_address")) if valid or "vrf" not in neighbor else None
        entries[path] = (_cell(neighbor.get("vrf")), peer, neighbor)
    return entries, vrfs if valid else {}


def _family_entries(fields):
    entries, selectors = {}, {}
    for family in fields.get("families") or ():
        if not isinstance(family, Mapping) or not isinstance(family.get("afi"), str):
            continue
        cell = _cell(family.get("vrf"), family["afi"], family.get("safi"))
        selectors[family.get("path")] = cell
        for neighbor in family.get("neighbors") or ():
            if isinstance(neighbor, Mapping) and isinstance(neighbor.get("path"), str):
                entries[neighbor["path"]] = (cell, _address(neighbor.get("peer")), neighbor)
    return entries, selectors


def _proved(mine, kinds, cell, peer, fields, value=None, temporal=None, strength=None):
    """Whether an obligation of one of `kinds` about (device, cell, peer) has a row that proves the value.

    The row must have the obligation's own subject, one of `fields`, an `Equals` predicate (of
    `value` when one is named), `asserted` polarity, no evidence reference and, when named, the
    temporal requirement and the (witness, ceiling) pair.
    """
    for item in mine:
        if item.kind not in kinds or item.cell != cell or item.peer != peer:
            continue
        subject = c.SubjectKey(item.device, cell, peer)
        for row in item.rows:
            if (isinstance(row, c.Row) and row.subject == subject and row.field in fields
                    and row.evidence is None
                    and (strength is None or (row.witness, row.ceiling) == strength)
                    and isinstance(row.expected, c.Equals) and row.polarity is c.Polarity.ASSERTED
                    and (value is None or (type(row.expected.value) is type(value) and row.expected.value == value))
                    and (temporal is None or row.temporal == temporal)):
                return True
    return False


def _vrf_entry_cell(path, known):
    """The cell of a VRF list entry from its stored path and name, or None when the fields do not say."""
    return known.get(path)


def _detail_guarded(mine, kind, cell, peer, details):
    """Whether a claim of `kind` about the neighbor reads its own detail and carries both point guards."""
    for item in mine:
        if item.kind != kind or item.cell != cell or item.peer != peer:
            continue
        subject = c.SubjectKey(item.device, cell, peer)
        sealed = [details[ref] for ref in item.reads if ref in details]
        if not any(read.device == item.device and read.cell == cell and dict(read.parameters) == {"peer": peer}
                   for read in sealed):
            continue
        guards = {(row.field, row.expected) for row in item.rows
                  if isinstance(row, c.Row) and row.subject == subject and row.evidence is None
                  and row.polarity is c.Polarity.ASSERTED and row.temporal == "point"}
        if {("graceful_timer", c.Equals("none")), ("detail_state", DETAIL_STATES[kind])} <= guards:
            return True
    return False


def _entry_need(leaf, cell, peer, neighbor, mine, action=None, details=None):
    """Why a verified leaf of a neighbor entry has no support, or None when it has."""
    if peer is None:
        return "cannot_check"
    if leaf in {"neighbor_address", "peer"}:
        return None if _proved(mine, POSITIVE, cell, peer, PRESENCE_FIELDS) else "neighbor"
    if leaf == "remote_as":
        value = _asn(neighbor.get("remote_as"))
        if value is None:
            return "cannot_check"
        return None if _proved(mine, POSITIVE, cell, peer, {"remote_as"}, value) else "remote_as"
    if leaf in {"shutdown", "shutdown.set"}:
        value = neighbor.get("shutdown")
        value = value.get("set") if isinstance(value, Mapping) else value
        if type(value) is not bool:
            return "cannot_check"
        kind, state, temporal = SESSION[value]
        if not _proved(mine, {kind}, cell, peer, {"state"}, state, temporal, SAMPLED_PROOF if value else STABLE_PROOF):
            return "admin_down" if value else "established"
        if not value and action in LINE_CHECKED and not _proved(
                mine, {NO_SHUTDOWN_LINE}, cell, peer, {"shutdown_line"}, "none", "point"):
            return "no_shutdown_line"
        if not value and action in LINE_CHECKED and not all(
                _detail_guarded(mine, kind, cell, peer, details or {}) for kind in (ESTABLISHED, NO_SHUTDOWN_LINE)):
            return "neighbor_detail"
        return None
    if leaf == "activate":
        value = neighbor.get("activate")
        if type(value) is not bool:
            return "cannot_check"
        kind = ACTIVATED if value else NOT_ACTIVATED
        return None if _proved(mine, {kind}, cell, peer, {"activated"}, value) else (
            "activated" if value else "not_activated")
    return "no_recipe"


def _process(mine, local_as, cell=None):
    """Whether a process claim on the device (in `cell` when named) has a `local_as` row of that number."""
    return any(_proved([item], {PROCESS_PRESENT}, item.cell, "", {"local_as"}, local_as)
               for item in mine if cell is None or item.cell == cell)


def _entry_prefix(path, entries):
    return next((key for key in entries if path.startswith(f"{key}.")), None)


def _row_need(path, fields, mine, entries, selectors, vrfs, supported_entries, action=None, details=None):
    """Why a verified leaf has no support, or None when it has.

    supported_entries holds each neighbor entry path with a verified leaf that has support.
    """
    if path == "config.as_number":
        value = _asn(fields.get("as_number"))
        if value is None:
            return "cannot_check"
        return None if _process(mine, value) else "process"
    prefix = _entry_prefix(path, entries)
    if prefix is not None:
        cell, peer, neighbor = entries[prefix]
        return _entry_need(path[len(prefix) + 1:], cell, peer, neighbor, mine, action, details)
    selector = next((key for key in selectors if path in {f"{key}.afi", f"{key}.safi", f"{key}.vrf"}), None)
    if selector is not None:
        return None if any(entry.startswith(f"{selector}.") for entry in supported_entries) else "family_entry"
    vrf_entry = re.fullmatch(r"(config\.vrfs\[\d+\])\.vrf", path)
    if vrf_entry is None:
        return "no_recipe"
    # Either form of support needs the entry's own known cell; a neighbor supports it only from that cell.
    cell = _vrf_entry_cell(vrf_entry.group(1), vrfs)
    if cell is None:
        return "cannot_check"
    if any(entry.startswith(f"{vrf_entry.group(1)}.") and entries[entry][0] == cell for entry in supported_entries):
        return None
    local_as = _asn(fields.get("as_number"))
    if local_as is None:
        return "cannot_check"
    return None if _process(mine, local_as, cell) else "vrf_entry"


def leaf_violations(plan, task_records):
    """Each verified BGP row without positive support in the plan's obligations."""
    records = _records(task_records)
    problems, found = sorted({code for code, _detail in plan.problems}), []
    tasks, origin = _tasks(plan, records)
    found.extend({**item, "category": _categories().get((item["stored"] or (None, item["action"]))[1]),
                  "problems": problems} for item in origin)
    for sequence, (device, action, verified) in sorted(tasks.items()):
        if (action not in GLOBAL_KEYS and action not in FAMILY_ACTIONS) or not verified:
            continue
        fields = (records.get(sequence) or {}).get("fields")
        fields = fields if isinstance(fields, Mapping) else {}
        mine = [item for item in plan.obligations if item.device == device and item.category == BGP]
        details = {read.read: read for read in plan.reads if read.read_id == DETAIL_READ}
        if action in GLOBAL_KEYS:
            written = {item["path"] for item in plan.coverage if item["sequence"] == sequence}
            (entries, vrfs), selectors = _global_entries(fields, GLOBAL_KEYS[action], written), {}
        else:
            (entries, selectors), vrfs = _family_entries(fields), {}
        leaves = [path for path in verified if path is not None and path != "state"]
        # Entry leaves first: a selector needs a supported entry of its own family or VRF entry.
        needs = {path: _row_need(path, fields, mine, entries, selectors, vrfs, (), action, details)
                 for path in leaves if _entry_prefix(path, entries) is not None}
        supported_entries = {_entry_prefix(path, entries) for path, need in needs.items() if need is None}
        needs.update({path: _row_need(path, fields, mine, entries, selectors, vrfs, supported_entries, action, details)
                      for path in leaves if path not in needs})
        supported = any(need is None for need in needs.values())
        needs.update({path: None if supported else "supported_leaf"
                      for path in verified if path is None or path == "state"})
        found.extend({"rule": "leaf", "sequence": sequence, "action": action, "device": device,
                      "category": BGP, "paths": [path], "needs": needs[path], "problems": problems}
                     for path in _sorted_paths(needs) if needs[path] is not None)
    return found


def violations(plan, task_records):
    return record_violations(task_records) + floor_violations(plan, task_records) + leaf_violations(plan, task_records)


def derivation():
    """`product` while the derivation and every registered category are the ones found at import."""
    registry = categories.REGISTRY
    same = (obligations.derive is _PRODUCT_DERIVE and registry.keys() == _PRODUCT_REGISTRY.keys()
            and all(registry[name] is item for name, item in _PRODUCT_REGISTRY.items()))
    return "product" if same else "replaced"


def checking(build_plan, test, target):
    """Wrap a plan builder so each plan it returns is checked and its violations are appended to target.

    The wrapped builder returns the same plan and never raises for the check itself.
    """
    built = []

    def checked(task_records, hostvars, *args, **kwargs):
        derived = derivation()
        plan = build_plan(task_records, hostvars, *args, **kwargs)
        built.append(None)
        try:
            found = violations(plan, task_records)
        except Exception as error:  # noqa: BLE001
            found = [{"rule": "checker_error", "error": f"{type(error).__name__}: {error}"}]
        if found:
            with open(target, "a", encoding="utf-8") as stream:
                stream.writelines(json.dumps({"test": test, "plan": len(built), "derivation": derived, **item},
                                             sort_keys=True) + "\n"
                                  for item in found)
        return plan

    return checked
