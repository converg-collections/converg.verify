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
- `show ipv6 ospf neighbor | json` and `show ipv6 ospf interface | json` (OSPFv3,
  instance 0, one full adjacency on a broadcast link), read by their own parsers,
  `parse_neighbor_v3` and `parse_interface_v3`, and the interface answer of a
  device with no OSPFv3 process, `{"vrfs": {}}`.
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
            raise PackError(f"duplicate JSON key (type {type(key).__name__})")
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
        raise PackError(f"{where} has an invalid {key} (type {type(value).__name__})")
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
        raise PackError(f"{where} has an invalid stateTime (type {type(epoch).__name__})")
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
        raise PackError(f"{where} has an invalid interfaceMask (type {type(mask).__name__})")
    priority, cost = data.get("priority"), data.get("cost")
    passive = data.get("passive")
    if passive is not None and not isinstance(passive, bool):
        raise PackError(f"{where} has an invalid passive (type {type(passive).__name__})")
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


def _process(instance, vrf, process, *, with_max_lsa=True):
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
    if not with_max_lsa:
        return f.result({'process': {'router_id': router_id, 'areas': sorted(areas)}}, ())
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


# OSPFv3. EOS prints one OSPFv3 instance, key "0", per VRF; the cell's process is
# that key (ospf_fields.EOS_OSPFV3_INSTANCE). Only the default VRF is read.
_V3_MISSING = ("the device returned no OSPFv3 instance in the default VRF; "
               "EOS prints the same when no OSPFv3 process runs")


def _v3_instance(raw, where, *, empty_instance_is_absent=True):
    """Return the default VRF's OSPFv3 instance, or None when the answer holds none.

    The answer must hold exactly one VRF section, the default VRF, and exactly
    one instance, instance 0; any other shape is refused by name. An empty VRF map
    or instance map is the device's answer without an OSPFv3 process.
    """
    try:
        payload = json.loads(raw, object_pairs_hook=_unique_object)
    except (TypeError, ValueError) as error:
        raise PackError(f"{where}: the device did not return valid JSON") from error
    except PackError as error:
        raise PackError(f"{where}: {error}") from error
    vrfs = payload.get("vrfs") if isinstance(payload, dict) else None
    if not isinstance(vrfs, dict):
        raise PackError(f"{where}: the JSON has no VRF map")
    if not vrfs:
        return None
    if set(vrfs) != {"default"}:
        raise PackError(f"{where}: the JSON must hold exactly one VRF section, the default VRF")
    section = vrfs["default"]
    instances = section.get("instList") if isinstance(section, dict) else None
    if not isinstance(instances, dict):
        raise PackError(f"{where}: the JSON has no OSPFv3 instance map")
    if not instances and empty_instance_is_absent:
        return None
    if set(instances) != {f.EOS_OSPFV3_INSTANCE}:
        raise PackError(f"{where}: the OSPFv3 instance must be instance {f.EOS_OSPFV3_INSTANCE}")
    instance = instances[f.EOS_OSPFV3_INSTANCE]
    if not isinstance(instance, dict):
        raise PackError(f"{where}: instance {f.EOS_OSPFV3_INSTANCE} is not an object")
    return instance


def parse_process_v3(raw: str) -> ParseResult:
    """Read the O5c process in the default VRF. O5d returned an empty VRF map."""
    instance = _v3_instance(raw, 'OSPFv3 process', empty_instance_is_absent=False)
    return (f.result({}, ()) if instance is None else
            _process(instance, 'default', f.EOS_OSPFV3_INSTANCE, with_max_lsa=False))


def _v3_missing() -> ParseResult:
    return c.ParseResult({}, (c.Unreadable("", None, "cell_not_readable", _V3_MISSING,
                                           "an OSPFv3 process read (capture O5c), which decides presence"),))


def parse_neighbor_v3(raw: str) -> ParseResult:
    """Parse `show ipv6 ospf neighbor | json` for the default VRF's OSPFv3 instance.

    EOS has no detail form for OSPFv3 (`% Invalid input`). Entries are under
    ospf3NeighborEntries and are keyed `<router id>/<interface>` as on OSPFv2. EOS
    prints no drState, no neighbor address and no state change count, so the
    record carries no address and no state_changes, and the neighbor's role is
    derived from its own routerId against the designatedRouter and
    backupDesignatedRouter router ids printed in the same entry. The area is the
    entry's areaId. O5d returned an empty VRF map from the neighbor read when
    the process was absent. Report cell_not_readable for that cell.
    """
    instance = _v3_instance(raw, _NEIGHBOR_WHERE)
    if instance is None:
        return _v3_missing()
    entries = _field(instance, "ospf3NeighborEntries", _NEIGHBOR_WHERE)
    if not isinstance(entries, list):
        raise PackError(f"{_NEIGHBOR_WHERE}: ospf3NeighborEntries is not a list")
    found: dict[str, dict] = {}
    parts = []
    for entry in entries:
        key, record, unread = _neighbor_v3(entry)
        if key in found:
            raise f.duplicate_neighbor(record["router_id"], record["interface"], _NEIGHBOR_WHERE)
        found[key] = record
        parts.extend(unread)
    return f.result(found, parts)


def _neighbor_v3(entry: Any) -> tuple[str, dict, list]:
    router_id = f.ipv4(_field(entry, "routerId", _NEIGHBOR_WHERE), _NEIGHBOR_WHERE, "neighbor router id")
    where = f"{_NEIGHBOR_WHERE} neighbor {router_id}"
    interface = _text(entry, "interfaceName", where)
    key = f.neighbor_key(router_id, interface)
    record = f.Record(key)
    details = _field(entry, "details", where)
    raw_area = _field(entry, "areaId", where)
    dr = f.ipv4(_field(entry, "designatedRouter", where), where, "designatedRouter")
    bdr = f.ipv4(_field(entry, "backupDesignatedRouter", where), where, "backupDesignatedRouter")
    raw_state = _field(entry, "adjacencyState", where)
    priority = entry.get("priority")
    return key, record.values({
        "router_id": router_id,
        "interface": interface,
        "area": f.area(raw_area, where),
        "raw_area": raw_area,
        "state": record.state(raw_state, where, _STATE_ALIASES),
        "raw_state": raw_state,
        "neighbor_role": f.elected_role(router_id, dr, bdr),
        "raw_role": None,
        "priority": None if priority is None else f.counter(priority, where, "priority"),
        "dr_address": dr,
        "bdr_address": bdr,
        "uptime": _uptime(_field(details, "stateTime", f"{where} details"), where),
    }, where), record.parts


def parse_interface_v3(raw: str) -> ParseResult:
    """Parse `show ipv6 ospf interface | json` for the default VRF's OSPFv3 instance.

    Interfaces are under `indices`, not `interfaces`. The address is the
    link-local interfaceAddress; OSPFv3 prints no mask, so prefix_length is None.
    EOS prints no router id of its own in either OSPFv3 read, so the local role is
    the device's state word and is not checked against the DR and BDR ids. Each
    entry names its VRF, which must be the section's. An empty VRF map is the
    whole-cell part cell_not_readable (captured with no OSPFv3 process).
    """
    instance = _v3_instance(raw, _INTERFACE_WHERE)
    if instance is None:
        return _v3_missing()
    indices = _field(instance, "indices", _INTERFACE_WHERE)
    if not isinstance(indices, dict):
        raise PackError(f"{_INTERFACE_WHERE}: indices is not an object")
    records, parts = {}, []
    for name, data in indices.items():
        records[name], unread = _interface_v3(name, data)
        parts.extend(unread)
    return f.result(records, parts)


def _interface_v3(name: str, data: Any) -> tuple[dict, list]:
    where = f"{_INTERFACE_WHERE} interface {name}"
    record = f.Record(name)
    if _field(data, "vrf", where) != "default":
        raise PackError(f"{where} names VRF (type {type(data['vrf']).__name__}) inside the default VRF section")
    raw_state = _text(data, "state", where)
    raw_area = _field(data, "area", where)
    priority, cost = data.get("priority"), data.get("cost")
    passive = data.get("passive")
    if passive is not None and not isinstance(passive, bool):
        raise PackError(f"{where} has an invalid passive (type {type(passive).__name__})")
    network = _text(data, "interfaceType", where)
    return record.values({
        "interface": name,
        "area": f.area(raw_area, where),
        "raw_area": raw_area,
        "local_role": record.word(raw_state, _LOCAL_ROLES, where, "interface state", ("local_role",)),
        "raw_local_state": raw_state,
        "address": f.link_local(_field(data, "interfaceAddress", where), where, "interfaceAddress"),
        "prefix_length": None,
        "process": f.EOS_OSPFV3_INSTANCE,
        "router_id": None,
        "network_type": record.word(network, _NETWORK_TYPES, where, "network type", ("network_type",)),
        "raw_network_type": network,
        "passive": passive,
        "priority": None if priority is None else f.counter(priority, where, "priority"),
        "cost": None if cost is None else f.counter(cost, where, "cost"),
        "dr_router_id": _optional_ipv4(data, "designatedRouter", where),
        "bdr_router_id": _optional_ipv4(data, "backupDesignatedRouter", where),
        "neighbor_count": f.counter(_field(data, "neighborCount", where), where, "neighborCount"),
        "adjacent_count": None,
        "adjacent_neighbors": None,
        "line_status": None,
        "line_protocol": None,
    }, where), record.parts


from functools import partial

from ansible_collections.converg.verify.plugins.plugin_utils.categories import ospf

OSPFV3_CELL = c.Cell.from_dict({'vrf': 'default', 'protocol': 'ospfv3', 'process': f.EOS_OSPFV3_INSTANCE})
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
    c.Read(f.PROCESS_READ, OSPFV3_CELL, 'show ipv6 ospf | json', parse_process_v3,
           True, enumerates=True, key_domain=f.ospf_key, schema=partial(f.schema, f.PROCESS_READ)),
    c.Read(f.INTERFACE_READ, OSPFV3_CELL, 'show ipv6 ospf interface | json', parse_interface_v3,
           True, enumerates=True, key_domain=f.ospf_key, schema=partial(f.schema, f.INTERFACE_READ)),
    c.Read(f.NEIGHBOR_READ, OSPFV3_CELL, 'show ipv6 ospf neighbor | json', parse_neighbor_v3,
           True, (), availability_reason='uncertified_clock_basis', enumerates=True,
           key_domain=f.ospf_key, schema=partial(f.schema, f.NEIGHBOR_READ)),
)
ADAPTERS = {adapter.action: adapter for adapter in (
    f.OspfAdapter(PLATFORM.platform, 'ospfv2'),
    f.OspfAdapter(PLATFORM.platform, 'ospf_interfaces'),
    f.OspfAdapter(PLATFORM.platform, 'ospfv3'),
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
