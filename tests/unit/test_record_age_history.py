"""Record ages cannot claim time before their first linked retained read."""
import hashlib
import json
from collections.abc import Mapping
from dataclasses import replace
from datetime import datetime
from pathlib import Path

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import (
    bindings,
    categories,
    deciding,
    obligations,
    planning,
    verdict,
)
from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import ios_ospf
from ansible_collections.converg.verify.plugins.plugin_utils.bindings.ospf_fields import (
    is_neighbor_key,
)
from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp
from ansible_collections.converg.verify.plugins.plugin_utils.records import (
    Acquisition,
    Obligation,
    ReadInstance,
)
from read_fixtures import record, timing

FIXTURES = Path(__file__).parent / 'fixtures'
TIMING = json.loads((FIXTURES / 'ospf_record_age_timing.json').read_text())
KEY = '10.100.255.2/GigabitEthernet5'
CELL = c.Cell.from_dict({'vrf': 'default', 'protocol': 'ospfv2', 'process': '1'})
FIELDS = (
    c.FactField('key', c.Role.KEY, is_neighbor_key),
    c.FactField('state', c.Role.STATE, values={'FULL', 'EXSTART', '2WAY'}),
    c.FactField('uptime', c.Role.WITNESS, lambda v: isinstance(v, Mapping)),
    c.FactField('state_changes', c.Role.COUNTER, lambda v: type(v) is int, refutes_stability=True),
)


def rows(item):
    return (c.Row(item.subject, 'state', c.Equals('FULL'), c.Polarity.ASSERTED,
                  'stable', 'interval', 'ospf.neighbor / state', witness='uptime'),)


def decode(device, values, cell):
    return c.FamilyFacts(tuple(c.FactRecord(c.SubjectKey(device, cell, key), FIELDS,
        {'key': key, **{f.name: value[f.name] for f in FIELDS if f.name != 'key'}})
        for key, value in values['ospf.neighbor'].items()))


def omega(intents):
    """The probe derives one adjacency claim for each intent subject."""
    for intent in intents:
        identity = hashlib.sha256(repr((intent.subject, 'ospf.adjacency.full')).encode()).hexdigest()[:16]
        item = Obligation(identity, intent.device, 'ospf.adjacency.full', intent.peer, {}, cell=intent.cell,
                          category='ospf')
        yield replace(item, rows=rows(item))


def captured_history(monkeypatch, group, numbers, *, key=KEY, required=3, interval=5):
    category = replace(bgp.CATEGORY, name='ospf', cells=('vrf', 'protocol', 'process'), fields=FIELDS,
        decode=decode, rows=rows, omega=omega, key_domain=is_neighbor_key, describe=lambda cell: "OSPF adjacency",
        kinds=(c.ClaimKind('ospf.adjacency.full', ('ospf.neighbor',), True, witness='uptime'),),
        preservation=c.PreservationSpec(c.Health('state', c.Equals('FULL')), 'uptime', lambda cell, count: 'OSPF adjacency'))
    declaration = c.Read('ospf.neighbor', CELL, 'show ip ospf neighbor detail',
                        ios_ospf.parse_neighbor_detail, True, ('uptime',), key_domain=is_neighbor_key, enumerates=True)
    binding = c.Binding('ospf', 'cisco.ios.ios', (declaration,), (), {}, witnesses=(ios_ospf.UPTIME,))
    monkeypatch.setitem(categories.REGISTRY, 'ospf', category)
    monkeypatch.setitem(bindings.REGISTRY, ('ospf', binding.platform), binding)
    read = ReadInstance.create('ios-01', binding.platform, declaration.read_id, CELL, {}, declaration.command)
    intents = [c.AssertionSet('ospf', c.SubjectKey('ios-01', CELL, key), binding.platform, ())]
    (item,) = (replace(claim, reads=(read.read,)) for claim in obligations.sealed(intents, required))
    files = [f'ios_ospf_neighbor_detail_{group}_{n}.txt' for n in numbers]
    origin = datetime.fromisoformat(TIMING[files[0]]['start'])
    rounds = tuple(Acquisition(n, declaration.parse((FIXTURES / name).read_text()), timing(
        (datetime.fromisoformat(TIMING[name]['start']) - origin).total_seconds(),
        (datetime.fromisoformat(TIMING[name]['end']) - origin).total_seconds())) for n, name in enumerate(files))
    observed = replace(record({}, read=read), rounds=rounds)
    policy = planning.SamplingPolicy(initial_delay=0, interval=interval, required_samples=required)
    plan = planning.Plan(run_id='record-age-probe', observation_started_at=0, devices=['ios-01'],
        packs={'ios-01': binding.platform}, reads=[read], obligations=[item], intents=intents, sampling_policy=policy,
        preservation={'enabled': False, 'started_monotonic': None, 'excluded': {}})
    sealed = {**plan.to_dict(), 'digest': plan.digest()}
    result = deciding.reconcile(sealed, [{'device': 'ios-01', 'plan_digest': plan.digest(),
                                         'observations': [observed.to_dict()]}])
    verdict.validate_scope(result.scope, result.summary, result.preservation, result.status, sealed)
    return result


@pytest.mark.parametrize('numbers', [(0,), (0, 1)])
def test_record_age_never_licenses_before_first_read(monkeypatch, numbers):
    # The omitted preceding capture shows EXSTART inside the old claimed 15 s prefix.
    prior = ios_ospf.parse_neighbor_detail((FIXTURES / 'ios_ospf_neighbor_detail_refute_1.txt').read_text())
    assert prior[KEY]['state'] == 'EXSTART'
    result = captured_history(monkeypatch, 'chain', numbers)
    assert result.status == 'FAIL' and result.codes == ['CONVERGENCE_TIMEOUT']
    assert all(f.evidence_scope != 'interval' for f in result.findings)


def test_real_record_age_chain_spans_target(monkeypatch):
    result = captured_history(monkeypatch, 'chain', (0, 1, 2, 3))
    assert result.status == 'PASS'
    assert (result.findings[0].evidence_basis, result.findings[0].evidence_scope) == ('record_age', 'interval')
    assert '17.8 s' in result.findings[0].detail


def test_real_equal_counter_rebirth_refutes(monkeypatch):
    result = captured_history(monkeypatch, 'rebirth', (0, 1), key='10.100.255.2/GigabitEthernet2', interval=4)
    assert result.status == 'FAIL' and result.codes == ['STATE_MISMATCH']
    assert 'rebuilt' in result.findings[0].detail


def test_schedule_valid_refutation_inside_needed_span(monkeypatch):
    result = captured_history(monkeypatch, 'refute', (0, 1, 2))
    assert result.status == 'FAIL' and result.codes == ['STATE_MISMATCH']
    assert 'counter increased' in result.findings[0].detail
