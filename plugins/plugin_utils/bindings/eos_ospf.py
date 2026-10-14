# SPDX-License-Identifier: GPL-3.0-or-later
"""OSPF read parsers for EOS.

Pure parsers with literal and parameterised OSPFv2 reads.

Certified shapes, all from cEOS 4.32.0F captures in tests/unit/fixtures:
- `show ip ospf neighbor detail | json`: adjacencyState `full`, `2Ways`, `init`
  and `exchStart`; drState `DR`, `BDR`, `DROTHER` and null (no role printed);
  the empty entry list.
- `show ip ospf interface | json`: broadcast interfaces in state `dr`,
  `backupDr` and `drOther`, and a loopback, which EOS prints as a broadcast
  interface in state `dr`.
The cell is (vrf, instance); the JSON nests entries under vrfs.<vrf>.instList.<id>.

Both parsers return a ParseResult. A role, state or network type word no capture
shows is an unreadable part on its record (reason unknown_word), and every other
field and record still reads. Each field is its own JSON key, so an unknown word
leaves the other fields of the entry readable. A JSON type error, a missing
field, a duplicate key and a missing cell stay whole-read refusals.
"""
from __future__ import annotations

import json
import math
from typing import Any

from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import ospf_fields as f
from ansible_collections.converg.verify.plugins.plugin_utils.contract import ParseResult
from ansible_collections.converg.verify.plugins.plugin_utils.packs.base import PackError
from ansible_collections.converg.verify.plugins.plugin_utils.packs.eos import PLATFORM

_NEIGHBOR_WHERE = f"{PLATFORM.pack_name} {f.NEIGHBOR_READ}"
_INTERFACE_WHERE = f"{PLATFORM.pack_name} {f.INTERFACE_READ}"

# Words are admitted only once a capture shows them, and any other word is an
# unreadable part on its record (unknown_word). A role is None only when the
# device printed no role: drState null, seen in init, exchStart and a first full
# sample, always with DR 0.0.0.0. None selects the strict FULL expectation, never
# the 2-Way allowance.
_NEIGHBOR_ROLES = {"DR": "DR", "BDR": "BDR", "DROTHER": "DROTHER"}
_LOCAL_ROLES = {"dr": "DR", "backupDr": "BDR", "drOther": "DROTHER"}
# EOS has no loopback network type: a loopback prints interfaceType broadcast.
_NETWORK_TYPES = {"broadcast": "broadcast"}
# EOS state spellings that are not RFC names, each printed by a capture.
_STATE_ALIASES = {"2Ways": "2WAY", "exchStart": "EXSTART"}


def parse_neighbor_detail(raw: str, *, vrf: str = "default",
                          process: str = "1") -> ParseResult:
    """Parse one (vrf, instance) cell of `show ip ospf neighbor detail | json`.

    Records are keyed `<router id>/<interface>`: one router seen on two interfaces
    is two adjacencies and two records, and the same router seen twice on one
    interface is refused. An empty ospfNeighborEntries list is a valid empty result. A missing VRF or
    instance is refused: it is not measured whether EOS omits an instance that
    has no neighbors, so its absence cannot stand for zero neighbors. The key
    domain is `ospf_fields.is_neighbor_key`.
    """
    instance = _instance(raw, vrf, process, _NEIGHBOR_WHERE)
    return _neighbors(instance)


def _neighbors(instance):
    entries = _field(instance, "ospfNeighborEntries", _NEIGHBOR_WHERE)
    if not isinstance(entries, list):
        raise PackError(f"{_NEIGHBOR_WHERE}: ospfNeighborEntries is not a list")
    neighbors: dict[str, dict] = {}
    parts = []
    for entry in entries:
        key, record, found = _neighbor(entry)
        if key in neighbors:
            raise f.duplicate_neighbor(record["router_id"], record["interface"],
                                       _NEIGHBOR_WHERE)
        neighbors[key] = record
        parts.extend(found)
    return f.result(neighbors, parts)


def parse_interface(raw: str, *, vrf: str = "default",
                    process: str = "1") -> ParseResult:
    """Parse one (vrf, instance) cell of `show ip ospf interface | json`.

    EOS lists no adjacent router ids, only neighborCount. That count is the
    completeness data for the neighbor read on the same interface. The key
    domain is `ospf_fields.is_interface_key`.
    """
    instance = _instance(raw, vrf, process, _INTERFACE_WHERE)
    return _interfaces(instance, process)


def _interfaces(instance, process):
    interfaces = _field(instance, "interfaces", _INTERFACE_WHERE)
    if not isinstance(interfaces, dict):
        raise PackError(f"{_INTERFACE_WHERE}: interfaces is not an object")
    records, parts = {}, []
    for name, data in interfaces.items():
        records[name], found = _interface(name, data, process)
        parts.extend(found)
    return f.result(records, parts)


def _unique_object(pairs: list[tuple[str, Any]]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise PackError(f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def _instance(raw: str, vrf: str, process: str, where: str) -> dict:
    try:
        payload = json.loads(raw, object_pairs_hook=_unique_object)
    except (TypeError, ValueError) as error:
        raise PackError(f"{where}: the device did not return valid JSON") from error
    except PackError as error:
        raise PackError(f"{where}: {error}") from error
    node: Any = payload
    for key, label in (("vrfs", "vrfs"), (vrf, f"VRF {vrf}"), ("instList", "instList"),
                       (process, f"instance {process}")):
        if not isinstance(node, dict) or key not in node:
            raise PackError(f"{where}: the JSON has no {label} section")
        node = node[key]
    if not isinstance(node, dict):
        raise PackError(f"{where}: instance {process} in VRF {vrf} is not an object")
    return node


def _field(data: Any, key: str, where: str) -> Any:
    if not isinstance(data, dict):
        raise PackError(f"{where} is not an object")
    if key not in data:
        raise PackError(f"{where} has no {key} field")
    return data[key]


def _text(data: Any, key: str, where: str) -> str:
    value = _field(data, key, where)
    if not isinstance(value, str) or not value:
        raise PackError(f"{where} has an invalid {key} {value!r}")
    return value


def _optional_ipv4(data: dict, key: str, where: str) -> str | None:
    return None if data.get(key) is None else f.ipv4(data[key], where, key)


def _neighbor(entry: Any) -> tuple[str, dict, list]:
    router_id = f.ipv4(_field(entry, "routerId", _NEIGHBOR_WHERE), _NEIGHBOR_WHERE,
                       "neighbor router id")
    where = f"{_NEIGHBOR_WHERE} neighbor {router_id}"
    interface = _text(entry, "interfaceName", where)
    key = f.neighbor_key(router_id, interface)
    record = f.Record(key)
    details = _field(entry, "details", where)
    raw_state = _field(entry, "adjacencyState", where)
    raw_role = _field(entry, "drState", where)
    raw_area = _field(details, "areaId", f"{where} details")
    address = f.ipv4(_field(entry, "interfaceAddress", where), where, "interfaceAddress")
    dr = _optional_ipv4(details, "designatedRouter", where)
    bdr = _optional_ipv4(details, "backupDesignatedRouter", where)
    role = None if raw_role is None else record.word(raw_role, _NEIGHBOR_ROLES, where,
                                                     "drState", ("neighbor_role",))
    if role is not f.UNREAD:
        f.check_role(role, address, dr, bdr, where, f"drState {raw_role!r}")
    priority = entry.get("priority")
    state = record.state(raw_state, where, _STATE_ALIASES)
    return key, record.values({
        "router_id": router_id,
        "interface": interface,
        "address": address,
        "area": f.area(raw_area, where),
        "raw_area": raw_area,
        "state": state,
        "raw_state": raw_state,
        "neighbor_role": role,
        "raw_role": raw_role,
        "priority": None if priority is None else f.counter(priority, where, "priority"),
        "dr_address": dr,
        "bdr_address": bdr,
        "uptime": _uptime(_field(details, "stateTime", f"{where} details"), where),
        "state_changes": f.counter(_field(details, "numberOfStateChanges", f"{where} details"),
                                   where, "numberOfStateChanges"),
    }, where), record.parts


def _uptime(epoch: Any, where: str) -> dict:
    """Keep stateTime raw. It is a device epoch and no device clock read is certified."""
    if isinstance(epoch, bool) or not isinstance(epoch, (int, float)) or not (
            math.isfinite(epoch) and epoch >= 0):
        raise PackError(f"{where} has an invalid stateTime {epoch!r}")
    return {
        "seconds": None, "semantics": "since_last_state_change", "granularity_seconds": None,
        "certified": False, "basis": "eos_epoch", "transition_epoch": epoch,
    }


def _interface(name: str, data: Any, process: str) -> tuple[dict, list]:
    where = f"{_INTERFACE_WHERE} interface {name}"
    record = f.Record(name)
    raw_state = _text(data, "state", where)
    raw_area = _field(data, "area", where)
    mask = _field(data, "interfaceMask", where)
    if isinstance(mask, bool) or not isinstance(mask, int) or not 0 <= mask <= 32:
        raise PackError(f"{where} has an invalid interfaceMask {mask!r}")
    priority, cost = data.get("priority"), data.get("cost")
    passive = data.get("passive")
    if passive is not None and not isinstance(passive, bool):
        raise PackError(f"{where} has an invalid passive {passive!r}")
    network = _text(data, "interfaceType", where)
    return record.values({
        "interface": name,
        "area": f.area(raw_area, where),
        "raw_area": raw_area,
        "local_role": record.word(raw_state, _LOCAL_ROLES, where, "interface state",
                                  ("local_role",)),
        "raw_local_state": raw_state,
        "address": f.ipv4(_field(data, "interfaceAddress", where), where, "interfaceAddress"),
        "prefix_length": mask,
        "process": process,
        "router_id": None,
        "network_type": record.word(network, _NETWORK_TYPES, where, "network type",
                                    ("network_type",)),
        "raw_network_type": network,
        "passive": passive,
        "priority": None if priority is None else f.counter(priority, where, "priority"),
        "cost": None if cost is None else f.counter(cost, where, "cost"),
        "dr_router_id": _optional_ipv4(data, "designatedRouter", where),
        "bdr_router_id": _optional_ipv4(data, "backupDesignatedRouter", where),
        "neighbor_count": f.counter(_field(data, "neighborCount", where), where,
                                    "neighborCount"),
        "adjacent_count": None,
        "adjacent_neighbors": None,
        "line_status": None,
        "line_protocol": None,
    }, where), record.parts


def parse_process(raw: str, *, vrf: str = 'default', process: str = '1') -> ParseResult:
    """Read a process from the enumerated VRF and instance maps; missing means absent."""
    try:
        payload = json.loads(raw, object_pairs_hook=_unique_object)
    except (TypeError, ValueError) as error:
        raise PackError('OSPF process output is not valid JSON') from error
    if not isinstance(payload, dict) or not isinstance(payload.get('vrfs'), dict):
        raise PackError('OSPF process output lacks the VRF map')
    vrfs = payload['vrfs']
    if vrf not in vrfs:
        return f.result({}, ())
    selected = vrfs[vrf]
    if not isinstance(selected, dict) or not isinstance(selected.get('instList'), dict):
        raise PackError('OSPF process output lacks the instance map')
    instances = selected['instList']
    if process not in instances:
        return f.result({}, ())
    instance = instances[process]
    return _process(instance, vrf, process)


def _process(instance, vrf, process):
    if not isinstance(instance, dict):
        raise PackError('OSPF process instance is not an object')
    if (instance.get('vrf') != vrf or not ospf.integer(instance.get('instanceId'))
            or str(instance['instanceId']) != process):
        raise PackError('OSPF process identity disagrees with its container')
    router_id = f.ipv4(instance.get('routerId'), 'OSPF process', 'router id')
    area_list = instance.get('areaList')
    if not isinstance(area_list, dict):
        raise PackError('OSPF process lacks the area map')
    areas = []
    for key, value in area_list.items():
        area = f.area(key, 'OSPF process')
        if not isinstance(value, dict) or value.get('areaId') != area:
            raise PackError('OSPF process area identity disagrees with its container')
        areas.append(area)
    count = f.counter(instance.get('numAreas'), 'OSPF process', 'area count')
    if len(set(areas)) != count or len(areas) != count:
        raise PackError('OSPF process area count disagrees with its area list')
    maximum = instance.get('maxLsaInformation')
    if not isinstance(maximum, dict):
        raise PackError('OSPF process lacks maximum LSA information')
    max_lsa = f.counter(maximum.get('maxLsa'), 'OSPF process', 'maximum LSA count')
    return f.result({'process': {'router_id': router_id, 'areas': sorted(areas), 'max_lsa': max_lsa}}, ())


def _vrf_instance(raw):
    """Return the one VRF and the one instance of a per-VRF answer, or None when it has none."""
    try:
        payload = json.loads(raw, object_pairs_hook=_unique_object)
    except (TypeError, ValueError) as error:
        raise PackError('OSPF output is not valid JSON') from error
    vrfs = payload.get('vrfs') if isinstance(payload, dict) else None
    if vrfs == {}:
        return None
    if not isinstance(vrfs, dict) or len(vrfs) != 1:
        raise PackError('the JSON must contain exactly one VRF section')
    vrf, data = next(iter(vrfs.items()))
    if not f.vrf_parameter(vrf) or not isinstance(data, dict):
        raise PackError('OSPF VRF section is invalid')
    instances = data.get('instList', {})
    if instances == {}:
        return None
    if not isinstance(instances, dict) or len(instances) != 1:
        raise PackError('the JSON must contain exactly one OSPF instance')
    process, instance = next(iter(instances.items()))
    if not f.process_parameter(process) or not isinstance(instance, dict):
        raise PackError('OSPF instance is invalid')
    return vrf, process, instance


_MISSING_INSTANCE = ('the device returned no OSPF instance for that VRF: the VRF does not exist or has no OSPF process; '
                     'EOS prints the same for both')


def _missing_instance():
    return c.ParseResult({}, (c.Unreadable('', None, 'cell_not_readable', _MISSING_INSTANCE, 'OSPF VRF selection'),))


def parse_neighbor_detail_vrf(raw: str) -> ParseResult:
    """Parse `show ip ospf neighbor detail vrf V | json` for its one OSPF instance."""
    selected = _vrf_instance(raw)
    if selected is None:
        return _missing_instance()
    return _neighbors(selected[2])


def parse_interface_vrf(raw: str) -> ParseResult:
    """Parse `show ip ospf interface vrf V | json`; records carry the instance id as `process`."""
    selected = _vrf_instance(raw)
    if selected is None:
        return _missing_instance()
    return _interfaces(selected[2], selected[1])


def parse_process_vrf(raw: str) -> ParseResult:
    """Parse `show ip ospf vrf V | json` and return the instance's VRF and process id."""
    selected = _vrf_instance(raw)
    if selected is None:
        return f.result({}, ())
    vrf, process, instance = selected
    parsed = _process(instance, vrf, process)
    return c.ParseResult({**parsed.value, 'vrf': vrf, 'process_id': process}, parsed.unreadable)


from functools import partial

from ansible_collections.converg.verify.plugins.plugin_utils.categories import ospf

READS = (
    c.Read(f.INTERFACE_READ, ospf.CELL, 'show ip ospf interface | json', parse_interface,
           True, enumerates=True, key_domain=f.ospf_key, schema=partial(f.schema, f.INTERFACE_READ)),
    c.Read(f.NEIGHBOR_READ, ospf.CELL, 'show ip ospf neighbor detail | json', parse_neighbor_detail,
           True, (), availability_reason='uncertified_clock_basis', enumerates=True,
           key_domain=f.ospf_key, schema=partial(f.schema, f.NEIGHBOR_READ)),
    c.Read(f.PROCESS_READ, ospf.CELL, 'show ip ospf | json', parse_process,
           True, enumerates=True, key_domain=f.ospf_key, schema=partial(f.schema, f.PROCESS_READ)),
    c.Read(f.INTERFACE_READ, f.TEMPLATE_CELL, 'show ip ospf interface vrf {vrf} | json', parse_interface_vrf,
           False, enumerates=True,
           parameters=('vrf', 'process'), domains={'vrf': f.vrf_parameter, 'process': f.process_parameter},
           key_domain=f.ospf_key, schema=partial(f.schema, f.INTERFACE_READ)),
    c.Read(f.NEIGHBOR_READ, f.TEMPLATE_CELL, 'show ip ospf neighbor detail vrf {vrf} | json', parse_neighbor_detail_vrf,
           True, (), availability_reason='uncertified_clock_basis', enumerates=True,
           parameters=('vrf', 'process'), domains={'vrf': f.vrf_parameter, 'process': f.process_parameter},
           key_domain=f.ospf_key, schema=partial(f.schema, f.NEIGHBOR_READ)),
    c.Read(f.PROCESS_READ, f.TEMPLATE_CELL, 'show ip ospf vrf {vrf} | json', parse_process_vrf,
           True, enumerates=True,
           parameters=('vrf', 'process'), domains={'vrf': f.vrf_parameter, 'process': f.process_parameter},
           key_domain=f.ospf_key, schema=partial(f.schema, f.PROCESS_READ)),
)
ADAPTERS = {adapter.action: adapter for adapter in (
    f.OspfAdapter(PLATFORM.platform, 'ospfv2'),
    f.OspfAdapter(PLATFORM.platform, 'ospf_interfaces'),
)}
ADMISSIONS = tuple(
    c.Admission(name, 'state' if name == 'adjacency' else name,
                'OSPF operational interface and adjacency fields',
                'tests/unit/fixtures/eos_ospf_interface_bdr.json',
                'OSPF interface and neighbor detail') for name in (*ospf.INTERFACE_FIELDS, 'adjacency'))
ADMISSIONS += tuple(
    c.Admission(name, name, 'Enumerated OSPF process fields',
                'tests/unit/fixtures/eos_ospf_process_default.json',
                'OSPF process detail') for name in ospf.PROCESS_FIELDS)
BINDING = c.Binding('ospf', PLATFORM.platform, READS, ADMISSIONS, ADAPTERS,
                    witnesses=(c.WitnessSource('uptime', c.WitnessKind.EPOCH, 'eos_epoch', resets_on_leaving=False),))
