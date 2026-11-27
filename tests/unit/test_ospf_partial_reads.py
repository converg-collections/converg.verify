"""OSPF partial reads reach reconciliation: the part is unavailable, the rest verifies.

This module installs a probe
category and binding for the duration of each test only, with the real OSPF
parsers and their key domains, so the parts the parsers return travel the same
path a registered read will take: the normaliser's key check, the fact index
attachment or decoder propagation, row evaluation and the verdict summary.

Inputs named SYNTHETIC are derived in the test from a real capture by the one
edit the test names. They are never device output.
"""
import json
from dataclasses import replace
from pathlib import Path

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import (
    bindings,
    categories,
    deciding,
    packs,
    planning,
)
from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import (
    eos_ospf,
    ios_ospf,
)
from ansible_collections.converg.verify.plugins.plugin_utils.bindings.ospf_fields import (
    INTERFACE_READ,
    NEIGHBOR_READ,
    UNREAD,
    Record,
    is_interface_key,
    is_neighbor_key,
)
from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp
from ansible_collections.converg.verify.plugins.plugin_utils.packs.base import PackError
from ansible_collections.converg.verify.plugins.plugin_utils.records import (
    Acquisition,
    Obligation,
    Observation,
    ReadInstance,
)
from read_fixtures import timing

FIXTURES = Path(__file__).parent / "fixtures"
IOS, EOS = "cisco.ios.ios", "arista.eos.eos"
DEVICE = {IOS: "ios-01", EOS: "eos-01"}
CELL = c.Cell((("vrf", "default"), ("instance", "1")))
PARSERS = {
    (IOS, NEIGHBOR_READ): ("show ip ospf neighbor detail", ios_ospf.parse_neighbor_detail),
    (IOS, INTERFACE_READ): ("show ip ospf interface", ios_ospf.parse_interface),
    (EOS, NEIGHBOR_READ): ("show ip ospf neighbor detail | json", eos_ospf.parse_neighbor_detail),
    (EOS, INTERFACE_READ): ("show ip ospf interface | json", eos_ospf.parse_interface),
}
DOMAINS = {NEIGHBOR_READ: is_neighbor_key, INTERFACE_READ: is_interface_key}
RECORD_FIELDS = (
    "router_id", "interface", "address", "area", "raw_area", "state", "raw_state",
    "neighbor_role", "raw_role", "priority", "dr_address", "bdr_address", "uptime",
    "state_changes", "prefix_length", "process", "network_type", "raw_network_type", "cost",
    "local_role", "raw_local_state", "passive", "dr_router_id", "bdr_router_id",
    "neighbor_count", "adjacent_count", "adjacent_neighbors", "line_status", "line_protocol",
)
FIELDS = (
    c.FactField("key", c.Role.KEY, lambda v: isinstance(v, str)),
    c.FactField("present", c.Role.CONFIG, lambda v: v is True),
    *(c.FactField(name, c.Role.STATE, lambda v: True, optional=True) for name in RECORD_FIELDS),
)


def read(name: str) -> str:
    return (FIXTURES / name).read_text(encoding="utf-8")


def decode(device, values, cell, *, unreadable):
    records = []
    for read_id, value in values.items():
        for key, record in value.items():
            parts = {field: part.reason for part in unreadable.get(read_id, ()) if part.key == key
                     for field in (part.fields or {"*"})}
            records.append(c.FactRecord(c.SubjectKey(device, cell, key), FIELDS,
                                        {"key": key, "present": True, **record}, frozenset(parts), parts))
    return c.FamilyFacts(tuple(records))


def rows(obligation):
    read_id = obligation.expected["read"]
    return tuple(
        c.Row(obligation.subject, field, c.Equals(value), c.Polarity.ASSERTED, "point", "point",
              f"{read_id} / {field}", detail=f"{obligation.subject.key} {field} differs")
        for field, value in obligation.expected.items() if field != "read")


CATEGORY = replace(bgp.CATEGORY, name="ospf", cells=("instance", "vrf"), fields=FIELDS,
                   decode=decode, rows=rows,
                   kinds=(c.ClaimKind("ospf.probe", (NEIGHBOR_READ, INTERFACE_READ)),),
                   key_domain=lambda key: is_neighbor_key(key) or is_interface_key(key),
                   describe=lambda cell: "OSPF probe records",
                   preservation=replace(bgp.CATEGORY.preservation,
                                        describe=lambda cell, count=None: "OSPF probe records"))


def probe_reads(platform):
    return {read_id: c.Read(read_id, CELL, command, parse, True, key_domain=DOMAINS[read_id],
                            schema=bindings.declared_read(platform, read_id).schema, enumerates=True)
            for (owner, read_id), (command, parse) in PARSERS.items() if owner == platform}


def reconcile(monkeypatch, platform, raws, expectations, *, publish_to=None):
    """Seal a probe plan, observe `raws` once, and reconcile.

    `expectations` is a list of (read id, subject key, {field: expected value}).
    Returns the verdict and the obligation ids in the same order.
    """
    declared = probe_reads(platform)
    monkeypatch.setitem(bindings.REGISTRY, ("ospf", platform), c.Binding(
        "ospf", platform, tuple(declared.values()), (), {}))
    monkeypatch.setattr(bindings, '_READ_REGISTRY', bindings._build_read_registry(bindings.REGISTRY))
    device = DEVICE[platform]
    instances = {read_id: ReadInstance.create(device, platform, read_id, CELL, {}, read.command)
                 for read_id, read in declared.items()}
    items = [Obligation(f"{number:016x}", device, "ospf.probe", key, {"read": read_id, **fields},
                        cell=CELL, category="ospf", reads=(instances[read_id].read,))
             for number, (read_id, key, fields) in enumerate(expectations)]
    items = [replace(item, rows=rows(item)) for item in items]
    # The probe derives each expectation's claim from its own intent. One subject can carry
    # several expectations, so each intent names its expectation by its source number.
    derived = [replace(item, reads=()) for item in items]
    monkeypatch.setitem(categories.REGISTRY, "ospf", replace(
        CATEGORY, omega=lambda intents: [derived[intent.sources[0] - 1] for intent in intents]))
    intents = [c.AssertionSet("ospf", item.subject, platform, (), sources=(number,))
               for number, item in enumerate(items, 1)]
    used = {read_id for read_id, _, _ in expectations}
    pack = packs.for_platform(platform)
    observations = []
    for read_id in sorted(used):
        parsed = declared[read_id].parse(raws[read_id])
        record = Observation(instances[read_id].read, device, pack.name, pack.version,
                             (Acquisition(0, parsed, timing()),)).to_dict()
        observations.append(record)
    plan = planning.Plan(
        run_id="ospf-partial", observation_started_at=0, devices=[device],
        reads=[instances[read_id] for read_id in sorted(used)], obligations=items, intents=intents,
        packs={device: platform}, sampling_policy=planning.SamplingPolicy(initial_delay=0),
        preservation={"enabled": False, "started_monotonic": None, "excluded": {}})
    sealed = {**plan.to_dict(), "digest": plan.digest()}
    fragment = {"device": device, "plan_digest": plan.digest(), "observations": observations}
    result = deciding.reconcile(sealed, [fragment])
    if publish_to is not None:
        from ansible.errors import AnsibleError
        from ansible_collections.converg.verify.plugins.plugin_utils import artifact, spool
        from test_deciding import action, decided_run, enforce_action

        spool.close_run()
        try:
            body, _ = deciding.build_body_and_counts(sealed, [fragment])
            written = artifact.write(publish_to / 'published', plan.run_id, result, body, {})
            assert written.path.is_file()
            assert artifact.recomputed_result(result, body)['status'] == result.status
            run = decided_run(publish_to, monkeypatch, sealed, [fragment])
            assert spool.read_document(run, 'verdict')['summary'] == result.summary
            assert action(enforce_action, monkeypatch, args={'mode': 'audit'}).run()['converg_status'] == 'FAIL'
            with pytest.raises(AnsibleError, match='EVIDENCE_UNAVAILABLE'):
                action(enforce_action, monkeypatch).run()
        finally:
            spool.close_run()
    return result, [item.obligation_id for item in items]


def edit_block(raw, header, old, new):
    at = raw.index(header)
    ends = [raw.find(start, at + len(header)) for start in ("\n Neighbor ", "\nGigabit", "\nLoopback")]
    end = min((i + 1 for i in ends if i != -1), default=len(raw))
    assert old in raw[at:end]
    return raw[:at] + raw[at:end].replace(old, new, 1) + raw[end:]


def edit_entry(raw, section, pick, **changes):
    payload = json.loads(raw)
    payload["vrfs"]["default"]["instList"]["1"][section][pick].update(changes)
    return json.dumps(payload)


TWO_WAY = read("ios_ospf_neighbor_detail_2way_drother.txt")
SEGMENT = read("ios_ospf_interface_loopback_drother.txt")
EOS_NEIGHBORS = read("eos_ospf_neighbor_detail_bdr_drother.json")
EOS_INTERFACES = read("eos_ospf_interface_loopback_dr.json")


def point_to_point(raw):
    """SYNTHETIC: Gi5 of the segment capture in the shape IOS prints for point-to-point."""
    raw = edit_block(raw, "GigabitEthernet5 is up", "Type BROADCAST", "Type POINT_TO_POINT")
    return (raw.replace("State DROTHER, Priority 0", "State POINT_TO_POINT")
            .replace("  Designated Router (ID) 10.100.255.2, Interface address 10.100.1.2\n", "")
            .replace("  No backup designated router on this network\n", "")
            .replace("Neighbor Count is 2, Adjacent neighbor count is 1",
                     "Neighbor Count is 1, Adjacent neighbor count is 1")
            .replace("10.100.255.2  (Designated Router)\n  Suppress hello for 0 neighbor(s)\n"
                     "GigabitEthernet2", "10.100.255.2\n  Suppress hello for 0 neighbor(s)\n"
                     "GigabitEthernet2"))


# Each case: platform, read, SYNTHETIC input, the row on the part, the part's text,
# words its closing capture names, and rows on other records (or on readable
# fields of the same record) that must still verify.
CASES = {
    "ios unknown neighbor state": (
        IOS, NEIGHBOR_READ,
        edit_block(TWO_WAY, " Neighbor 10.100.255.2, interface address 10.100.0.2",
                   "State is FULL", "State is FULLY"),
        ("10.100.255.2/GigabitEthernet2", "state", "FULL"), "state: FULLY", "state word",
        [("10.100.255.2/GigabitEthernet5", {"state": "FULL"}),
         ("10.100.255.3/GigabitEthernet5", {"state": "2WAY"}),
         ("10.100.255.2/GigabitEthernet2", {"area": "0.0.0.0", "neighbor_role": "DR"})]),
    "ios trailing text on the DR line": (
        IOS, NEIGHBOR_READ,
        edit_block(TWO_WAY, " Neighbor 10.100.255.3", "DR is 10.100.1.2 BDR is 0.0.0.0",
                   "DR is 10.100.1.2 BDR is 0.0.0.0, extra"),
        ("10.100.255.3/GigabitEthernet5", "neighbor_role", "DROTHER"), "DR and BDR: , extra",
        "DR and BDR line",
        [("10.100.255.2/GigabitEthernet5", {"neighbor_role": "DR"}),
         ("10.100.255.3/GigabitEthernet5", {"state": "2WAY"})]),
    "ios point-to-point network type": (
        IOS, INTERFACE_READ, point_to_point(SEGMENT),
        ("GigabitEthernet5", "area", "0.0.0.0"), "network type: POINT_TO_POINT", "block shape",
        [("GigabitEthernet5", {"line_status": "up", "router_id": "10.100.255.1"}),
         ("GigabitEthernet2", {"network_type": "broadcast", "local_role": "BDR"}),
         ("Loopback9", {"network_type": "loopback", "area": "0.0.0.1"})]),
    "ios administratively down header": (
        IOS, INTERFACE_READ,
        edit_block(SEGMENT, "GigabitEthernet5 is up", "is up, line protocol is up",
                   "is administratively down, line protocol is up"),
        ("GigabitEthernet5", "line_status", "up"), "line status: administratively down", "shut",
        [("GigabitEthernet5", {"area": "0.0.0.0", "local_role": "DROTHER"}),
         ("GigabitEthernet2", {"line_status": "up"})]),
    "ios unreadable hello timer": (
        IOS, INTERFACE_READ,
        edit_block(SEGMENT, "GigabitEthernet5 is up", "Hello due in 00:00:05", "Hello due in NEVER"),
        ("GigabitEthernet5", "passive", False), "hello due: Hello due in NEVER", "hello due line",
        [("GigabitEthernet2", {"passive": False}),
         ("GigabitEthernet5", {"local_role": "DROTHER"})]),
    "eos unknown drState": (
        EOS, NEIGHBOR_READ, edit_entry(EOS_NEIGHBORS, "ospfNeighborEntries", 1, drState="p2p"),
        ("10.100.255.3/Ethernet4", "neighbor_role", "DROTHER"), "drState: p2p", "drState word",
        [("10.100.255.3/Ethernet4", {"state": "FULL"}),
         ("10.100.255.1/Ethernet1", {"neighbor_role": "BDR"})]),
    "eos unknown network type": (
        EOS, INTERFACE_READ,
        edit_entry(EOS_INTERFACES, "interfaces", "Ethernet4", interfaceType="pointToPoint"),
        ("Ethernet4", "network_type", "broadcast"), "network type: pointToPoint",
        "network type word",
        [("Ethernet4", {"area": "0.0.0.0", "local_role": "DR"}),
         ("Ethernet1", {"network_type": "broadcast"})]),
    "eos unknown interface state": (
        EOS, INTERFACE_READ, edit_entry(EOS_INTERFACES, "interfaces", "Loopback9", state="down"),
        ("Loopback9", "local_role", "DR"), "interface state: down", "interface state word",
        [("Loopback9", {"network_type": "broadcast"}), ("Ethernet4", {"local_role": "DR"})]),
}


@pytest.mark.parametrize("case", CASES)
def test_the_row_on_a_part_is_unavailable_and_every_other_row_verifies(monkeypatch, case):
    platform, read_id, raw, (key, field, value), text, closes, others = CASES[case]
    expectations = [(read_id, key, {field: value}), (read_id, key, {"present": True}),
                    *((read_id, other, fields) for other, fields in others)]
    result, ids = reconcile(monkeypatch, platform, {read_id: raw}, expectations)
    findings = {finding.obligation_id: finding for finding in result.findings}
    assert result.status == "FAIL"
    assert result.codes == ["EVIDENCE_UNAVAILABLE"]
    unavailable = findings[ids[0]]
    assert unavailable.code == "EVIDENCE_UNAVAILABLE"
    reason = 'unplaceable_line' if case in {'ios trailing text on the DR line', 'ios unreadable hello timer'} else 'unknown_word'
    for words in (f"unreadable ({reason})", key, field, closes, DEVICE[platform]):
        assert words in unavailable.detail
    # The key was read, so the subject is present, and the other rows verify.
    assert all(findings[i].status == "met" for i in ids[1:]), result.findings
    assert f"{read_id} on {DEVICE[platform]}: {key} unreadable" in result.summary
    assert text not in result.summary


def test_a_part_no_row_touches_is_listed_without_changing_the_verdict(monkeypatch):
    raw = edit_block(TWO_WAY, " Neighbor 10.100.255.3", "up for 00:02:07", "up for NEVER")
    result, _ = reconcile(monkeypatch, IOS, {NEIGHBOR_READ: raw}, [
        (NEIGHBOR_READ, "10.100.255.3/GigabitEthernet5", {"state": "2WAY"}),
        (NEIGHBOR_READ, "10.100.255.2/GigabitEthernet5", {"state": "FULL"})])
    assert result.status == "PASS", result
    assert "10.100.255.3/GigabitEthernet5 unreadable" in result.summary
    assert "uptime: Neighbor is up for NEVER" not in result.summary
    assert "unplaceable_line" in result.summary


def test_a_part_on_a_record_that_disagrees_elsewhere_still_refutes(monkeypatch):
    raw = edit_block(SEGMENT, "GigabitEthernet5 is up", "Hello due in 00:00:05", "Hello due in NEVER")
    result, ids = reconcile(monkeypatch, IOS, {INTERFACE_READ: raw}, [
        (INTERFACE_READ, "GigabitEthernet5", {"local_role": "DR"})])
    assert result.status == "FAIL"
    assert [f.code for f in result.findings if f.obligation_id == ids[0]] == ["STATE_MISMATCH"]


def test_the_normaliser_refuses_a_part_whose_key_is_outside_the_read_domain():
    # The header matches in full and its line status word is unknown, but the printed
    # name has no number, so it is not an interface name a part may key.
    raw = SEGMENT.replace("GigabitEthernet5 is up,", "Mgmt is testing,")
    assert ios_ospf.parse_interface(raw).unreadable[0].key == "Mgmt"
    with pytest.raises(PackError, match="no key in the read domain"):
        probe_reads(IOS)[INTERFACE_READ].parse(raw)


CAPTURES = [
    *((IOS, NEIGHBOR_READ, f"ios_ospf_neighbor_detail_{group}_{number}.txt")
      for group, count in (("chain", 4), ("rebirth", 2), ("young", 4), ("refute", 3))
      for number in range(count)),
    *((IOS, NEIGHBOR_READ, name) for name in (
        "ios_ospf_neighbor_detail_1d.txt", "ios_ospf_neighbor_detail_2way_drother.txt",
        "ios_ospf_neighbor_detail_4d.txt", "ios_ospf_neighbor_detail_absent.txt",
        "ios_ospf_neighbor_detail_exstart.txt", "ios_ospf_neighbor_detail_full.txt",
        "ios_ospf_neighbor_detail_both.txt")),
    *((IOS, INTERFACE_READ, name) for name in (
        "ios_ospf_interface_dr.txt", "ios_ospf_interface_loopback_drother.txt", "ios_ospf_interface_passive.txt")),
    *((EOS, NEIGHBOR_READ, name) for name in (
        "eos_ospf_neighbor_absent.json", "eos_ospf_neighbor_detail_2ways.json",
        "eos_ospf_neighbor_detail_bdr_drother.json", "eos_ospf_neighbor_detail_device_order.json",
        "eos_ospf_neighbor_detail_exchstart.json", "eos_ospf_neighbor_detail_full_no_dr.json",
        "eos_ospf_neighbor_detail_init.json", "eos_ospf_neighbor_full.json")),
    *((EOS, INTERFACE_READ, name) for name in (
        "eos_ospf_interface_bdr.json", "eos_ospf_interface_drother.json",
        "eos_ospf_interface_loopback_dr.json", "eos_ospf_interface_passive.json")),
]


@pytest.mark.parametrize(("platform", "read_id", "name"), CAPTURES)
def test_every_real_capture_reads_whole_with_no_part(platform, read_id, name):
    parsed = probe_reads(platform)[read_id].parse(read(name))
    assert isinstance(parsed, c.ParseResult) and parsed.unreadable == ()
    assert all(DOMAINS[read_id](key) for key in parsed)


# Captures of the per-process (IOS) and per-VRF (EOS) commands, read through the template reads.
SCOPED_CAPTURES = [
    (IOS, NEIGHBOR_READ, "ios_ospf_neighbor_detail_process2.txt"),
    (IOS, INTERFACE_READ, "ios_ospf_interface_process2.txt"),
    (EOS, NEIGHBOR_READ, "eos_ospf_neighbor_detail_vrf.json"),
]
# A missing process is a whole-cell part by design; an answer listing two VRFs is refused.
# Both have dedicated tests in test_ospf_cells.py.
REFUSED_CAPTURES = {"ios_ospf_no_process.txt", "eos_ospf_neighbor_detail_vrf_all.json"}


@pytest.mark.parametrize(("platform", "read_id", "name"), SCOPED_CAPTURES)
def test_every_scoped_capture_reads_whole_with_no_part(platform, read_id, name):
    selected = c.Cell.from_dict({"vrf": "CV_O", "protocol": "ospfv2", "process": "2"})
    declared = bindings.read_for(platform, read_id, selected)
    assert declared.parameters
    parsed = declared.parse(read(name))
    assert isinstance(parsed, c.ParseResult) and parsed.unreadable == () and parsed
    assert all(DOMAINS[read_id](key) for key in parsed)


def test_every_ospf_detail_capture_is_in_the_whole_read_list():
    # Summary and supplemental text captures have no registered detail parser.
    # Their meanings are checked beside the corresponding JSON and interface reads.
    assert {name for _, _, name in CAPTURES + SCOPED_CAPTURES} == {
        path.name for path in FIXTURES.glob("*_ospf_*") if "_process_" not in path.name} - {
        "ios_ospf_neighbor_full.txt", "ios_ospf_interface_passive_brief.txt", "eos_ospf_interface_passive.txt",
        *REFUSED_CAPTURES}


def test_a_field_left_unread_outside_every_part_is_refused_not_published():
    record = Record("GigabitEthernet5")
    record.add(("passive",), "unplaceable_line", "hello due: NEVER", "a capture")
    assert record.values({"passive": UNREAD, "area": "0.0.0.0"}, "probe") == {"area": "0.0.0.0"}
    with pytest.raises(PackError, match="left a field unread outside its parts"):
        record.values({"passive": UNREAD, "area": UNREAD}, "probe")


def test_a_part_text_is_cut_to_one_line_of_device_text():
    record = Record("GigabitEthernet5")
    record.add(("passive",), "unplaceable_line", "x" * 500, "a capture")
    assert len(record.parts[0].text) == 200


def test_unknown_word_publishes_and_replays(monkeypatch, tmp_path):
    platform, read_id, raw, (key, field, value), *_ = CASES['ios unknown neighbor state']
    result, _ = reconcile(monkeypatch, platform, {read_id: raw}, [(read_id, key, {field: value})], publish_to=tmp_path)
    assert 'unreadable (unknown_word)' in result.summary
