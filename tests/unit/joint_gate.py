"""Two synthetic categories on two devices, joined through the ordinary planning and evidence path."""
import hashlib
import json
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
IOS = 'cisco.ios.ios'
SRC_READ, DEP_READ = 'jsrc.table', 'jdep.table'
KEY = lambda value: isinstance(value, str) and bool(value)
BOOL = lambda value: type(value) is bool
TEXT = lambda value: isinstance(value, str)

SRC_FIELDS = (
    c.FactField('key', c.Role.KEY, KEY),
    c.FactField('present', c.Role.CONFIG, BOOL),
    c.FactField('state', c.Role.STATE, values=frozenset({'up', 'down'}), optional=True),
)
DEP_FIELDS = (
    c.FactField('key', c.Role.KEY, KEY),
    c.FactField('present', c.Role.CONFIG, BOOL),
    c.FactField('state', c.Role.STATE, values=frozenset({'up', 'down'}), optional=True),
    c.FactField('bound', c.Role.CONFIG, TEXT, optional=True),
)


def owner_records(values, cell, fields):
    """One record per key, each carrying the device its read came from."""
    records = []
    for reference, value in values.instances.items():
        device = values.reads[reference].device
        for key, extra in value.items():
            records.append(c.FactRecord(c.SubjectKey(device, cell, key), fields,
                                        {'key': key, 'present': True, **extra}))
    return c.FamilyFacts(tuple(records))


def source_rows(item):
    subject = c.SubjectKey(item.device, item.cell, item.peer)
    return (c.Row(subject, 'present', c.Equals(True), c.Polarity.ASSERTED, 'point', 'point', SRC_READ),)


def dep_rows(item):
    shape, source = item.expected['shape'], item.expected.get('source', 'alpha')
    subject = c.SubjectKey(item.device, item.cell, item.peer)
    own = c.Ref(source, 'jsrc', CELL, None, 'state')
    if shape == 'same':
        return (c.Row(subject, 'state', c.Equals('up'), c.Polarity.ASSERTED, 'point', 'point', SRC_READ,
                      detail='the source record is not up', evidence=own),)
    if shape == 'literal':
        return (c.Row(subject, 'state', c.Equals('up'), c.Polarity.ASSERTED, 'point', 'point', SRC_READ,
                      detail='the system record is not up', evidence=c.Ref(source, 'jsrc', CELL, 'system', 'state')),)
    if shape in {'defined', 'nested', 'undeclared'}:
        function = {'defined': 'one_of', 'nested': 'nested', 'undeclared': 'missing'}[shape]
        return (c.Row(subject, 'bound', c.Derived(function, (c.Ref(source, 'jsrc', CELL, '*', 'key'),)),
                      c.Polarity.ASSERTED, 'point', 'point', SRC_READ, detail='the bound name is not defined'),)
    if shape == 'members':
        scope = c.Scope(item.device, item.cell)
        return (c.SetRow(scope, c.Quantifier.EACH, 'state', c.Equals('up'), c.Polarity.ASSERTED, 'point', 'point',
                         SRC_READ, detail='a source record is not up', evidence=own),)
    if shape == 'withdrawn':
        return (c.Row(subject, 'present', c.Equals(True), c.Polarity.ABSENT, 'point', 'point', SRC_READ,
                      detail='the source still holds the record',
                      evidence=c.Ref(source, 'jsrc', CELL, None, 'present')),)
    if shape == 'interval':
        return (c.Row(subject, 'state', c.Equals('up'), c.Polarity.ASSERTED, 'stable', 'interval', SRC_READ,
                      witness='age', evidence=own),)
    raise ValueError(f'unknown shape {shape}')


def obligations_for(name, rows):
    def omega(intents):
        result = []
        for intent in intents:
            expected = {key: intent.get(key) for key in ('shape', 'source') if intent.get(key) is not None}
            identity = repr((name, intent.device, intent.peer, expected)).encode()
            kind = f'{name}.held' if expected.get('shape') == 'interval' else f'{name}.claimed'
            item = Obligation(hashlib.sha256(identity).hexdigest()[:16], intent.device, kind, intent.peer,
                              expected, category=name, cell=CELL)
            result.append(replace(item, rows=rows(item)))
        return result
    return omega


def one_of(names):
    return c.OneOf(frozenset(names))


def nested(names):
    return c.Derived('one_of', (c.Ref('alpha', 'jsrc', CELL, '*', 'key'),))


ATTRS = (
    c.Attribute('present', c.Kind.PRESENCE, BOOL, 'presence'),
    c.Attribute('shape', c.Kind.SCALAR, TEXT, 'row shape'),
    c.Attribute('source', c.Kind.SCALAR, TEXT, 'source device'),
)


def category(name, fields, rows, read, *, functions=None, kinds=None):
    return c.Category(
        name, (), ATTRS, fields,
        kinds or (c.ClaimKind(f'{name}.claimed', (read,)),),
        obligations_for(name, rows), rows,
        lambda device, values, cell: owner_records(values, cell, fields),
        lambda cell: f'synthetic {name} subjects', KEY,
        c.PreservationSpec(c.Health('present', c.Equals(True)), None,
                           lambda cell, count: f'synthetic {name} survivors'),
        creatable=True, functions=functions or {})


SOURCE = category('jsrc', SRC_FIELDS, source_rows, SRC_READ)
DEPENDENT = category('jdep', DEP_FIELDS, dep_rows, DEP_READ, functions={'one_of': one_of, 'nested': nested},
                     kinds=(c.ClaimKind('jdep.claimed', (DEP_READ,)),
                            c.ClaimKind('jdep.held', (DEP_READ,), temporal=True)))


class Adapter:
    states = frozenset({'merged'})
    state_reasons = MappingProxyType({})
    claimed_fields = ('state',)

    def __init__(self, category_, platform):
        self.category = category_
        self.platform = platform

    def invalid_fields(self, fields):
        return ()

    def supports(self, fields):
        return fields.get('state') in self.states

    def subject_keys(self, device, fields):
        return tuple(c.SubjectKey(device, CELL, key) for key in fields['config'])

    def to_assertions(self, device, fields, binding):
        return [engine.assert_named(self.category, binding, c.SubjectKey(device, CELL, key), values, fields['state'])
                for key, values in fields['config'].items()]


def read(read_id, enumerates=True):
    # Fake enumerating table: lists every subject of the cell (enumerates=True); a lookup passes False.
    return c.Read(read_id, CELL, f'show synthetic {read_id}', json.loads, True, enumerates=enumerates,
                  key_domain=KEY, schema=lambda value: None)


def install(monkeypatch, *, source_enumerates=True, source=SOURCE, dependent=DEPENDENT):
    for item, read_id, action_name, enumerates in ((source, SRC_READ, 'test.jsrc', source_enumerates),
                                                   (dependent, DEP_READ, 'test.jdep', True)):
        monkeypatch.setitem(categories.REGISTRY, item.name, item)
        declared = read(read_id, enumerates)
        adapter = Adapter(item, IOS)
        binding = c.Binding(item.name, IOS, (declared,), tuple(
            c.Admission(a.name, 'present', 'synthetic evidence', 'synthetic fixture', read_id) for a in ATTRS),
            {action_name: adapter})
        monkeypatch.setitem(bindings.REGISTRY, (item.name, IOS), binding)
        monkeypatch.setitem(bindings._READ_REGISTRY, (IOS, read_id, CELL), declared)
        monkeypatch.setitem(adapters._ADAPTERS, action_name, adapter)


HOSTVARS = {'alpha': {'ansible_network_os': IOS}, 'beta': {'ansible_network_os': IOS}}


def task(action_name, host, config, sequence):
    return {'sequence': sequence, 'action': action_name, 'host': host, 'args_available': True,
            'fields': {'state': 'merged', 'config': config}}


def tasks(shape, *, keys=('a',), source_keys=('a',), source='alpha'):
    dep = {key: {'present': True, 'shape': shape, 'source': source} for key in keys}
    return [task('test.jsrc', 'alpha', {key: {'present': True} for key in source_keys}, 1),
            task('test.jdep', 'beta', dep, 2)]


def plan_for(task_records, preservation=False):
    plan = planning.build_plan(task_records, HOSTVARS, preservation_enabled=preservation)
    plan.run_id, plan.observation_started_at = 'joint-test', 0
    return plan


def fragments_for(plan, values, *, rounds=1, skip=()):
    """values: device -> read id -> normalized value."""
    pack = packs.for_platform(IOS)
    result = []
    for device in plan.devices:
        if device in skip:
            continue
        observations = []
        for item in plan.reads:
            if item.device != device:
                continue
            value = values[device][item.read_id]
            observations.append(Observation(item.read, device, pack.name, pack.version, tuple(
                Acquisition(number, value, timing(5 + number * 6, 5.1 + number * 6))
                for number in range(rounds))).to_dict())
        result.append({'device': device, 'plan_digest': plan.digest(), 'observations': observations})
    return result


def execute(monkeypatch, tmp_path, task_records, values, *, preservation=False, skip=(), change=None):
    """Seal, decide, publish and enforce one synthetic joint run; return the decision."""
    plan = plan_for(task_records, preservation)
    assert not plan.problems, plan.problems
    sealed = json.loads(json.dumps({**plan.to_dict(), 'digest': plan.digest()}))
    fragments = fragments_for(plan, values, skip=skip)
    if change:
        change(sealed, fragments)
    result = deciding.reconcile(sealed, fragments)
    body, _ = deciding.build_body_and_counts(sealed, fragments)
    artifact.write(tmp_path / 'direct', 'joint-test', result, body, {})
    public = artifact.recomputed_result(result, body)
    assert public['status'] == result.status
    decided_run(tmp_path, monkeypatch, sealed, fragments)
    if result.status == 'PASS':
        assert action(enforce_action, monkeypatch).run()['converg_status'] == 'PASS'
    else:
        try:
            action(enforce_action, monkeypatch).run()
        except AnsibleError as error:
            assert any(code in str(error) for code in result.codes), str(error)
        else:
            raise AssertionError('enforce accepted a failing result')
    return result, plan


def finding(result, plan, device='beta'):
    ids = {item.obligation_id for item in plan.obligations if item.device == device}
    return [item for item in result.findings if item.obligation_id in ids]
