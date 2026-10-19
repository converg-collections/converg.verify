"""Synthetic deletion category through the ordinary planning and evidence path."""
import hashlib
import json
from collections.abc import Mapping
from dataclasses import replace
from types import MappingProxyType

from ansible.errors import AnsibleError
from ansible_collections.converg.verify.plugins.plugin_utils import (
    adapters,
    artifact,
    bindings,
    categories,
    deciding,
    engine,
    packs,
    planning,
)
from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
from ansible_collections.converg.verify.plugins.plugin_utils.records import (
    Acquisition,
    Obligation,
    Observation,
)
from read_fixtures import timing
from test_deciding import action, decided_run, enforce_action

CELL = c.Cell()
IOS, EOS = 'cisco.ios.ios', 'arista.eos.eos'
READ = 'deletion.table'
KIND = 'deletion.configured'
KEY = lambda value: isinstance(value, str) and bool(value)
BOOL = lambda value: type(value) is bool
FIELDS = (
    c.FactField('key', c.Role.KEY, KEY),
    c.FactField('present', c.Role.CONFIG, BOOL),
    c.FactField('enabled', c.Role.CONFIG, BOOL, optional=True),
    c.FactField('entries', c.Role.CONFIG, lambda value: isinstance(value, (tuple, list)), optional=True),
    c.FactField('owners', c.Role.CONFIG, lambda value: True, optional=True),
)
ATTRS = (
    c.Attribute('present', c.Kind.PRESENCE, BOOL, 'presence'),
    c.Attribute('enabled', c.Kind.SCALAR, BOOL, 'enabled'),
    c.Attribute('entries', c.Kind.SEQUENCE, lambda value: isinstance(value, (tuple, list)), 'entries'),
)


def rows(item):
    expected = item.expected
    if 'named' in expected:
        scope = c.Scope(item.device, item.cell, (c.FieldIn('key', expected['named'], negated=True),))
        return (c.SetRow(scope, c.Quantifier.EACH, 'present', c.Equals(False), c.Polarity.ABSENT,
                        'point', 'point', READ, at_least=0, empty_detail='no unnamed subject exists',
                        detail='an unnamed subject is still configured'),)
    if 'listed' in expected:
        scope = c.Scope(item.device, item.cell, (c.FieldIn('key', expected['listed']),))
        return (c.SetRow(scope, c.Quantifier.EACH, 'present', c.Equals(True), c.Polarity.ASSERTED,
                        'point', 'point', READ, at_least=0, empty_detail='no listed subject exists'),)
    if 'selection_keys' in expected:
        scope = c.Scope(item.device, item.cell, category='deletion', selection={'keys': expected['selection_keys']})
        return (c.SetRow(scope, c.Quantifier.EACH, 'present', c.Equals(False), c.Polarity.ABSENT,
                        'point', 'point', READ, at_least=0, empty_detail='no selected subject exists'),)
    subject = c.SubjectKey(item.device, item.cell, item.peer)
    return tuple(c.Row(subject, entry['field'], c.Equals(entry['value']), c.Polarity(entry['polarity']),
                       'point', 'point', READ, detail=(f"{item.peer} is still configured" if entry["field"] == "present" else
                           f"{item.peer} {entry['field']} {entry['value']} is still configured"))
                 for entry in expected['claims'])


def omega(intents):
    result = []
    def add(intent, expected, suffix=''):
        identity = repr((intent.device, intent.peer, suffix)).encode()
        item = Obligation(hashlib.sha256(identity).hexdigest()[:16], intent.device, KIND, intent.peer,
                          expected, category='deletion', cell=CELL)
        result.append(replace(item, rows=rows(item)))
    for intent in intents:
        claims = []
        deleting = any(a.attribute == 'present' and a.polarity is c.Polarity.ABSENT for a in intent.assertions)
        for assertion in intent.assertions:
            if deleting and assertion.polarity is c.Polarity.ASSERTED:
                # Deletion context describes what was deleted; it is never a claim.
                continue
            values = assertion.value if assertion.attribute == 'entries' and assertion.polarity is c.Polarity.ABSENT else (assertion.value,)
            for value in values:
                claims.append({'field': assertion.attribute, 'value': value, 'polarity': assertion.polarity.value})
        add(intent, {'claims': claims})
    overridden = [item for item in intents if item.state == 'overridden']
    if overridden:
        add(overridden[0], {'named': [item.peer for item in overridden]}, 'unnamed')
    return result


def decode(device, values, cell):
    return c.FamilyFacts(tuple(c.FactRecord(c.SubjectKey(device, cell, key), FIELDS,
        {'key': key, 'present': True, **value}) for key, value in values[READ].items()))


def select_scope(selection, family):
    return tuple(fact for fact in family.records if fact.subject.key in selection['keys'])


CATEGORY = c.Category('deletion', (), ATTRS, FIELDS, (c.ClaimKind(KIND, (READ,)),), omega, rows, decode,
    lambda cell: 'synthetic subjects', KEY,
    c.PreservationSpec(c.Health('present', c.Equals(True)), None, lambda cell, count: 'synthetic survivors'),
    creatable=True, select_scope=select_scope)


def _history(value):
    return isinstance(value, (tuple, list)) and all(
        isinstance(item, Mapping) and set(item) <= {'enabled'} and all(BOOL(v) for v in item.values())
        for item in value)


HISTORY = c.Attribute('history', c.Kind.SEQUENCE, _history, 'earlier context')
# The same category with a declared deletion context: a deleting expression may say what was deleted.
CONTEXT_CATEGORY = replace(CATEGORY, attributes=(*ATTRS, HISTORY), deletion_context=frozenset({'enabled'}),
                           deletion_history='history')


class Adapter:
    category = CATEGORY
    states = frozenset({'merged', 'deleted', 'overridden'})
    state_reasons = MappingProxyType({})
    claimed_fields = ('state',)

    def __init__(self, platform, category=CATEGORY):
        self.platform = platform
        self.category = category

    def invalid_fields(self, fields):
        return ()

    def supports(self, fields):
        return fields.get('state') in self.states

    def subject_keys(self, device, fields):
        return tuple(c.SubjectKey(device, CELL, key) for key in fields['config'])

    def to_assertions(self, device, fields, binding):
        result = []
        for key, values in fields['config'].items():
            values = dict(values)
            context = values.pop('context', None)
            result.append(engine.assert_named(self.category, binding, c.SubjectKey(device, CELL, key), values,
                                              fields['state'], context=context))
        return result


def install(monkeypatch, platform=IOS, *, enumerates=None, category=CATEGORY, adapter=None):
    monkeypatch.setitem(categories.REGISTRY, 'deletion', category)
    read = c.Read(READ, CELL, 'show synthetic subjects', json.loads, True,
                  enumerates=platform == IOS if enumerates is None else enumerates, key_domain=KEY,
                  schema=lambda value: None, unreadable_reasons=frozenset({'unplaceable_line'}))
    adapter = adapter or Adapter(platform, category)
    # The history is admitted on the field whose earlier values it carries.
    binding = c.Binding('deletion', platform, (read,), tuple(c.Admission(a.name, 'enabled' if a is HISTORY else a.name,
        'synthetic evidence', 'synthetic fixture', READ) for a in category.attributes), {'test.subjects': adapter})
    monkeypatch.setitem(bindings.REGISTRY, ('deletion', platform), binding)
    monkeypatch.setitem(bindings._READ_REGISTRY, (platform, READ, CELL), read)
    monkeypatch.setitem(adapters._ADAPTERS, 'test.subjects', adapter)
    return binding


def task(state='deleted', config=None, sequence=1):
    return {'sequence': sequence, 'action': 'test.subjects', 'host': 'router', 'args_available': True,
            'fields': {'state': state, 'config': {'alpha': {'present': True}} if config is None else config}}


def plan_for(tasks, platform=IOS, preservation=False):
    plan = planning.build_plan(tasks, {'router': {'ansible_network_os': platform}}, preservation_enabled=preservation)
    plan.run_id, plan.observation_started_at = 'deletion-test', 0
    return plan


def execute(monkeypatch, tmp_path, tasks, records, *, platform=IOS, incomplete=False, change_plan=None,
            preservation=False, category=CATEGORY):
    install(monkeypatch, platform, category=category)
    plan = plan_for(tasks, platform, preservation)
    assert not plan.problems, plan.problems
    if change_plan:
        change_plan(plan)
    pack = packs.for_platform(platform)
    observations = []
    for read in plan.reads:
        value = c.ParseResult(records, (c.Unreadable('', None, 'unplaceable_line', 'synthetic incomplete read', 'synthetic complete read'),)) if incomplete else records
        observations.append(Observation(read.read, 'router', pack.name, pack.version,
                            (Acquisition(0, value, timing(5, 5.1)),)).to_dict())
    sealed = json.loads(json.dumps({**plan.to_dict(), 'digest': plan.digest()}))
    fragment = {'device': 'router', 'plan_digest': plan.digest(), 'observations': observations}
    result = deciding.reconcile(sealed, [fragment])
    body, _ = deciding.build_body_and_counts(sealed, [fragment])
    artifact.write(tmp_path / 'direct', 'deletion-test', result, body, {})
    public = artifact.recomputed_result(result, body)
    assert public['status'] == result.status
    run = decided_run(tmp_path, monkeypatch, sealed, [fragment])
    if result.status == 'PASS':
        assert action(enforce_action, monkeypatch).run()['converg_status'] == 'PASS'
    else:
        try:
            action(enforce_action, monkeypatch).run()
        except AnsibleError as error:
            assert any(code in str(error) for code in result.codes), str(error)
        else:
            raise AssertionError('enforce accepted a failing result')
    return result, plan, run
