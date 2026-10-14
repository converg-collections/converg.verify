"""Product OSPF declarations and two-read sealed reconciliation."""
import json
from dataclasses import replace
from datetime import datetime
from pathlib import Path

from ansible_collections.converg.verify.plugins.plugin_utils import (
    bindings,
    categories,
    deciding,
    obligations,
    packs,
    planning,
    verdict,
)
from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import eos_ospf, ios_ospf
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import ospf_fields as f
from ansible_collections.converg.verify.plugins.plugin_utils.categories.ospf import CATEGORY, rows
from ansible_collections.converg.verify.plugins.plugin_utils.packs.base import PackError
from ansible_collections.converg.verify.plugins.plugin_utils.records import (
    Acquisition,
    Obligation,
    Observation,
    _plain,
)
from read_fixtures import timing
from test_seal_logic import HOSTVARS, bgp_task

FIXTURES = Path(__file__).parent / 'fixtures'
CELL = c.Cell.from_dict({'vrf': 'default', 'protocol': 'ospfv2', 'process': '1'})
KIND = 'ospf.adjacency.full'
IOS, EOS = 'cisco.ios.ios', 'arista.eos.eos'
TIMING = json.loads((FIXTURES / 'ospf_record_age_timing.json').read_text())


def raw(name):
    return (FIXTURES / name).read_text()


def install(monkeypatch, platform):
    module = ios_ospf if platform == IOS else eos_ospf
    binding = module.BINDING
    monkeypatch.setitem(categories.REGISTRY, 'ospf', CATEGORY)
    monkeypatch.setitem(bindings.REGISTRY, ('ospf', platform), binding)
    bindings._check_witnesses({('ospf', platform): binding})
    bindings._check_consumed_reads(categories.REGISTRY, {('ospf', platform): binding})
    for read in binding.reads:
        monkeypatch.setitem(bindings._READ_REGISTRY, (platform, read.read_id, read.cell), read)
    return binding


def plan_for(monkeypatch, platform, interfaces, *, interval=5, required=3, preservation=False):
    device = 'ios-01' if platform == IOS else 'eos-01'
    items = [Obligation(f'{n:016x}', device, KIND, '', {'interface': name, 'area': '0.0.0.0'},
                        cell=CELL, category='ospf') for n, name in enumerate(interfaces, 1)]
    items = [replace(item, rows=rows(item)) for item in items]
    monkeypatch.setattr(obligations, 'derive', lambda intents: items)
    task = bgp_task(1, device, '10.100.0.2', '65002', '65001')
    if platform == EOS:
        from test_intent import EOS_ACTION, config_task
        task = config_task(1, device, [{'neighbor_address': '10.100.0.1', 'remote_as': '65001'}],
                           action=EOS_ACTION, as_number='65002').to_dict()
    policy = planning.SamplingPolicy(initial_delay=0, interval=interval, required_samples=required)
    plan = planning.build_plan([task], HOSTVARS, sampling_policy=policy, preservation_enabled=preservation)
    plan.run_id, plan.observation_started_at = 'ospf-set-gate', 0
    plan.preservation = {'enabled': preservation, 'started_monotonic': 0, 'excluded': {}, 'subjects': []}
    return plan


def reconcile(monkeypatch, platform, interfaces, interface_raw, neighbor_raws, *,
              captured_names=None, interval=5, required=3, preservation=False, deadline=False,
              edit_observations=None):
    binding = install(monkeypatch, platform)
    plan = plan_for(monkeypatch, platform, interfaces, interval=interval, required=required, preservation=preservation)
    assert not plan.problems, plan.problems
    assert [read.read_id for read in plan.reads] == [f.INTERFACE_READ, f.NEIGHBOR_READ]
    declared = {read.read_id: binding.read(read.read_id, read.cell) for read in plan.reads}
    acquisitions = {read.read: [] for read in plan.reads}
    error = None
    origin = datetime.fromisoformat(TIMING[captured_names[0]]['start']) if captured_names else None
    for number, neighbor_raw in enumerate(neighbor_raws):
        if captured_names:
            bracket = TIMING[captured_names[number]]
            start = 20 + (datetime.fromisoformat(bracket['start'])-origin).total_seconds()
            end = 20 + (datetime.fromisoformat(bracket['end'])-origin).total_seconds()
        else:
            start, end = 20 + number * (interval+1), 20.1 + number * (interval+1)
        local_raw = interface_raw[number] if isinstance(interface_raw, (list, tuple)) else interface_raw
        pair = {f.INTERFACE_READ: (local_raw, timing(start-.2, start-.1)),
                f.NEIGHBOR_READ: (neighbor_raw, timing(start, end))}
        staged = []
        try:
            for read in plan.reads:
                source, bracket = pair[read.read_id]
                staged.append((read.read, Acquisition(number, declared[read.read_id].parse(source), bracket)))
        except PackError as failure:
            error = str(failure)
            break
        for reference, acquisition in staged:
            acquisitions[reference].append(acquisition)
    if deadline and error is None:
        error = 'observation deadline expired'
    pack = packs.for_platform(platform)
    observed = [Observation(read.read, read.device, pack.name, pack.version,
                            tuple(acquisitions[read.read]), error=error) for read in plan.reads]
    if edit_observations:
        observed = edit_observations(observed)
    sealed = {**plan.to_dict(), 'digest': plan.digest()}
    wires = []
    for observation in observed:
        wire = observation.to_dict()
        for acquisition, serialized in zip(observation.rounds, wire['rounds']):
            serialized['value'] = (c.ParseResult(_plain(acquisition.value), acquisition.value.unreadable)
                                   if isinstance(acquisition.value, c.ParseResult) else _plain(acquisition.value))
        wires.append(wire)
    result = deciding.reconcile(sealed, [{'device': plan.devices[0], 'plan_digest': plan.digest(),
                                         'observations': wires}])
    verdict.validate_scope(result.scope, result.summary, result.preservation, result.status, sealed)
    return result, plan, observed
