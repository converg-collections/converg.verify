"""Find coverage rows that say `verified` with no obligation behind them.

Two rules are checked on a built plan. Each violation is a plain dictionary with a `rule`.

`floor`: a task whose coverage has at least one `verified` row must have at least one
obligation on its own device in its adapter's category.

`leaf`, for BGP tasks: every `verified` row must have positive support in the plan's final
obligations, by this table. Being listed in the `named` set of an absence claim is never
support.

- A neighbor entry's address (`neighbor_address`, or `peer` in an address family entry):
  an obligation about that peer on the task's device in the entry's cell.
- `remote_as` of a neighbor entry: an obligation about that peer and cell whose expected
  remote AS is that number.
- `shutdown` or `shutdown.set`: true needs `SESSION_ADMIN_DOWN`, false needs
  `SESSION_ESTABLISHED`, for that peer and cell.
- `activate`: true needs `NEIGHBOR_ACTIVATED`, false needs `NEIGHBOR_NOT_ACTIVATED`.
- `config.as_number`: `PROCESS_PRESENT` on the device whose expected local AS is that number.
- A family or VRF selector (`afi`, `safi`, `vrf`, a VRF list entry's name): an obligation in
  that exact cell on the device.
- `state` and the task row: another verified leaf of the same task that has support.
- Any other verified BGP leaf: `no_recipe`. A leaf whose value or cell the stored fields do not
  hold: `cannot_check`.

The rule reads only the stored task fields and the final obligations. It does not use the
adapters or the code that labels coverage, so it checks that code from outside.
"""
from __future__ import annotations

import json
import re
from collections.abc import Mapping

from ansible_collections.converg.verify.plugins.plugin_utils import bindings
from ansible_collections.converg.verify.plugins.plugin_utils import contract as c

BGP = "bgp"
PROCESS_PRESENT = "bgp.process.present"
ACTIVATED, NOT_ACTIVATED = "bgp.neighbor.activated", "bgp.neighbor.not_activated"
ESTABLISHED, ADMIN_DOWN = "bgp.session.established", "bgp.session.admin_down"
# The neighbor list key of each BGP global action, and the address family actions.
GLOBAL_KEYS = {"cisco.ios.ios_bgp_global": "neighbors", "arista.eos.eos_bgp_global": "neighbor"}
FAMILY_ACTIONS = frozenset({"arista.eos.eos_bgp_address_family"})
_IPV4 = re.compile(r"\d{1,3}(?:\.\d{1,3}){3}")


def _categories():
    return {action: binding.category for binding in bindings.declared() for action in binding.adapters}


def _tasks(plan):
    """Each task of the plan's coverage: sequence to (device, action, verified paths)."""
    tasks = {}
    for item in plan.coverage:
        _device, _action, verified = tasks.setdefault(item["sequence"], (item["device"], item["action"], []))
        if item["disposition"] == "verified":
            verified.append(item["path"])
    return tasks


def _sorted_paths(paths):
    return sorted(paths, key=lambda path: (path is not None, path))


def floor_violations(plan):
    """Each task with a verified row and no obligation on its device in its adapter's category."""
    categories, problems = _categories(), sorted({code for code, _detail in plan.problems})
    found = []
    for sequence, (device, action, verified) in sorted(_tasks(plan).items()):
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


def _global_entries(fields, key):
    """Each neighbor entry path with (cell, peer, entry); each known VRF list entry path with its cell."""
    entries, vrfs = {}, {}
    for index, neighbor in enumerate(fields.get("neighbors") or ()):
        if not isinstance(neighbor, Mapping):
            continue
        path = neighbor.get("path", f"config.{key}[{index}]")
        cell = _cell(neighbor.get("vrf"))
        entries[path] = (cell, _address(neighbor.get("neighbor_address")), neighbor)
        if "path" in neighbor and "vrf" in neighbor:
            vrfs[path.rsplit(f".{key}[", 1)[0]] = cell
    return entries, vrfs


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


def _vrf_entry_cell(path, known, fields):
    """The cell of a VRF list entry named only by its index, or None when the fields cannot say."""
    if path in known:
        return known[path]
    others = sorted(set(fields.get("vrfs") or ()) - {cell.to_dict()["vrf"] for cell in known.values()})
    return _cell(others[0]) if len(others) == 1 else None


def _entry_need(leaf, cell, peer, neighbor, mine):
    """Why a verified leaf of a neighbor entry has no support, or None when it has."""
    if peer is None:
        return "cannot_check"
    about = [item for item in mine if item.peer == peer and item.cell == cell]
    if leaf in {"neighbor_address", "peer"}:
        return None if about else "neighbor"
    if leaf == "remote_as":
        value = _asn(neighbor.get("remote_as"))
        if value is None:
            return "cannot_check"
        return None if any(item.expected.get("remote_as") == value for item in about) else "remote_as"
    if leaf in {"shutdown", "shutdown.set"}:
        value = neighbor.get("shutdown")
        value = value.get("set") if isinstance(value, Mapping) else value
        if type(value) is not bool:
            return "cannot_check"
        kind = ADMIN_DOWN if value else ESTABLISHED
        return None if any(item.kind == kind for item in about) else ("admin_down" if value else "established")
    if leaf == "activate":
        value = neighbor.get("activate")
        if type(value) is not bool:
            return "cannot_check"
        kind = ACTIVATED if value else NOT_ACTIVATED
        return None if any(item.kind == kind for item in about) else ("activated" if value else "not_activated")
    return "no_recipe"


def _row_need(path, fields, mine, entries, selectors, vrfs):
    if path == "config.as_number":
        value = _asn(fields.get("as_number"))
        if value is None:
            return "cannot_check"
        return None if any(item.kind == PROCESS_PRESENT and item.expected.get("local_as") == value
                           for item in mine) else "process"
    prefix = next((key for key in entries if path.startswith(f"{key}.")), None)
    if prefix is not None:
        cell, peer, neighbor = entries[prefix]
        return _entry_need(path[len(prefix) + 1:], cell, peer, neighbor, mine)
    selector = next((key for key in selectors if path in {f"{key}.afi", f"{key}.safi", f"{key}.vrf"}), None)
    vrf_entry = re.fullmatch(r"(config\.vrfs\[\d+\])\.vrf", path)
    if selector is None and vrf_entry is None:
        return "no_recipe"
    cell = selectors[selector] if selector is not None else _vrf_entry_cell(vrf_entry.group(1), vrfs, fields)
    if cell is None:
        return "cannot_check"
    return None if any(item.cell == cell for item in mine) else "cell"


def leaf_violations(plan, task_records):
    """Each verified BGP row without positive support in the plan's obligations."""
    records = {record.get("sequence"): record for record in task_records or () if isinstance(record, Mapping)}
    problems, found = sorted({code for code, _detail in plan.problems}), []
    for sequence, (device, action, verified) in sorted(_tasks(plan).items()):
        if (action not in GLOBAL_KEYS and action not in FAMILY_ACTIONS) or not verified:
            continue
        fields = (records.get(sequence) or {}).get("fields")
        fields = fields if isinstance(fields, Mapping) else {}
        mine = [item for item in plan.obligations if item.device == device and item.category == BGP]
        if action in GLOBAL_KEYS:
            (entries, vrfs), selectors = _global_entries(fields, GLOBAL_KEYS[action]), {}
        else:
            (entries, selectors), vrfs = _family_entries(fields), {}
        needs = {path: _row_need(path, fields, mine, entries, selectors, vrfs)
                 for path in verified if path is not None and path != "state"}
        supported = any(need is None for need in needs.values())
        needs.update({path: None if supported else "supported_leaf"
                      for path in verified if path is None or path == "state"})
        found.extend({"rule": "leaf", "sequence": sequence, "action": action, "device": device,
                      "category": BGP, "paths": [path], "needs": needs[path], "problems": problems}
                     for path in _sorted_paths(needs) if needs[path] is not None)
    return found


def violations(plan, task_records):
    return floor_violations(plan) + leaf_violations(plan, task_records)


def checking(build_plan, test, target):
    """Wrap a plan builder so each plan it returns is checked and its violations are appended to target.

    The wrapped builder returns the same plan and never raises for the check itself.
    """
    built = []

    def checked(task_records, hostvars, *args, **kwargs):
        plan = build_plan(task_records, hostvars, *args, **kwargs)
        built.append(None)
        try:
            found = violations(plan, task_records)
        except Exception as error:  # noqa: BLE001
            found = [{"rule": "checker_error", "error": f"{type(error).__name__}: {error}"}]
        if found:
            with open(target, "a", encoding="utf-8") as stream:
                stream.writelines(json.dumps({"test": test, "plan": len(built), **item}, sort_keys=True) + "\n"
                                  for item in found)
        return plan

    return checked
