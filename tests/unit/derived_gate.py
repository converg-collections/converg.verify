"""A read on one device whose parameters come from another device's observed facts."""
import hashlib
import json
from dataclasses import replace
from time import monotonic
from types import MappingProxyType, SimpleNamespace

from ansible.errors import AnsibleError
from ansible_collections.converg.verify.plugins.action import decide as decide_action
from ansible_collections.converg.verify.plugins.action import enforce as enforce_action
from ansible_collections.converg.verify.plugins.action import observe as observe_action
from ansible_collections.converg.verify.plugins.plugin_utils import (
    adapters,
    bindings,
    categories,
    deciding,
    engine,
    observing,
    planning,
    spool,
)
from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
from ansible_collections.converg.verify.plugins.plugin_utils.records import Obligation
from support.ledger import anchor_run
from test_deciding import action

CELL = c.Cell()
IOS = 'cisco.ios.ios'
TABLE, PEER = 'dsrc.table', 'dsrc.peer'
KEY = lambda value: isinstance(value, str) and bool(value)
BOOL = lambda value: type(value) is bool
TEXT = lambda value: isinstance(value, str)
FIELDS = (
    c.FactField('key', c.Role.KEY, KEY),
    c.FactField('present', c.Role.CONFIG, BOOL),
    c.FactField('state', c.Role.STATE, values=frozenset({'up', 'down'}), optional=True),
)
ATTRS = (
    c.Attribute('present', c.Kind.PRESENCE, BOOL, 'presence'),
    c.Attribute('shape', c.Kind.SCALAR, TEXT, 'row shape'),
)
# The dependent device's source is the other device: hostnames sort the other way round.
SOURCE, DEPENDENT = 'zulu', 'alpha'
HOSTVARS = {SOURCE: {'ansible_network_os': IOS}, DEPENDENT: {'ansible_network_os': IOS}}


def decode(device, values, cell):
    """One record per key, from every instance, each carrying the device its read came from."""
    records = {}
    for reference, value in values.instances.items():
        owner = values.reads[reference].device
        for key, extra in value.items():
            records[c.SubjectKey(owner, cell, key)] = c.FactRecord(
                c.SubjectKey(owner, cell, key), FIELDS, {'key': key, 'present': True, **extra})
    return c.FamilyFacts(tuple(records.values()))


def rows(item):
    subject = c.SubjectKey(item.device, item.cell, item.peer)
    if item.kind == 'dsrc.followed':
        return (c.Row(subject, 'state', c.Equals('up'), c.Polarity.ASSERTED, 'point', 'point', PEER,
                      detail='the followed subject is not up'),)
    return (c.Row(subject, 'present', c.Equals(True), c.Polarity.ASSERTED, 'point', 'point', TABLE),)


def omega(intents):
    result = []
    for intent in intents:
        kind = 'dsrc.followed' if intent.get('shape') == 'follow' else 'dsrc.claimed'
        identity = repr((intent.device, intent.peer, kind)).encode()
        item = Obligation(hashlib.sha256(identity).hexdigest()[:16], intent.device, kind, intent.peer, {},
                          category='dsrc', cell=CELL)
        result.append(replace(item, rows=rows(item)))
    return result


CATEGORY = c.Category(
    'dsrc', (), ATTRS, FIELDS, (c.ClaimKind('dsrc.claimed', (TABLE,)), c.ClaimKind('dsrc.followed', (PEER,))),
    omega, rows, decode, lambda cell: 'synthetic derived subjects', KEY,
    c.PreservationSpec(c.Health('present', c.Equals(True)), None, lambda cell, count: 'synthetic survivors'),
    creatable=True)


class Adapter:
    category = CATEGORY
    states = frozenset({'merged'})
    state_reasons = MappingProxyType({})
    claimed_fields = ('state',)
    platform = IOS

    def invalid_fields(self, fields):
        return ()

    def supports(self, fields):
        return fields.get('state') in self.states

    def subject_keys(self, device, fields):
        return tuple(c.SubjectKey(device, CELL, key) for key in fields['config'])

    def to_assertions(self, device, fields, binding):
        return [engine.assert_named(CATEGORY, binding, c.SubjectKey(device, CELL, key), values, fields['state'])
                for key, values in fields['config'].items()]


def install(monkeypatch, platform=IOS):
    # The table lists every subject of the cell (enumerates=True); the peer read is keyed by
    # one derived subject and lists only that one (enumerates=False).
    table = c.Read(TABLE, CELL, 'show synthetic table', json.loads, True, enumerates=True,
                   key_domain=KEY, schema=lambda value: None)
    peer = c.Read(PEER, CELL, 'show synthetic peer {peer}', json.loads, True, enumerates=False,
                  key_domain=KEY, schema=lambda value: None, parameters=('peer',),
                  domains={'peer': KEY}, sources={'peer': 'derived:key'})
    monkeypatch.setitem(categories.REGISTRY, 'dsrc', CATEGORY)
    adapter = Adapter()
    adapter.platform = platform
    binding = c.Binding('dsrc', platform, (table, peer), tuple(
        c.Admission(a.name, 'present', 'synthetic evidence', 'synthetic fixture', TABLE) for a in ATTRS),
        {'test.dsrc': adapter})
    monkeypatch.setitem(bindings.REGISTRY, ('dsrc', platform), binding)
    for read in (table, peer):
        monkeypatch.setitem(bindings._READ_REGISTRY, (platform, read.read_id, CELL), read)
    monkeypatch.setitem(adapters._ADAPTERS, 'test.dsrc', adapter)


def probe_task(monkeypatch, device, platform):
    """Supply a test writer when the test provides its own obligation derivation."""
    install(monkeypatch, platform)
    return {**tasks()[0], 'host': device}


def tasks(source_keys=('a',), followed=('a',), *, both=False):
    def task(host, config, sequence):
        return {'sequence': sequence, 'action': 'test.dsrc', 'host': host, 'args_available': True,
                'fields': {'state': 'merged', 'config': config}}
    source = {key: {'present': True, **({'shape': 'follow'} if both else {})} for key in source_keys}
    return [task(SOURCE, source, 1),
            task(DEPENDENT, {key: {'present': True, 'shape': 'follow'} for key in followed}, 2)]


def plan_for(task_records):
    return planning.build_plan(task_records, HOSTVARS)


def run_flow(monkeypatch, tmp_path, outputs, *, task_records=None, skip=(), order=None):
    """Seal, observe each device through the observe action in plan order, then decide and enforce."""
    plan = plan_for(task_records or tasks())
    assert not plan.problems, plan.problems
    run = spool.open_run(base_dir=tmp_path / 'spool')
    spool.seal_run(run)
    # Started well before now, so the sealed initial delay has already passed.
    plan.run_id, plan.observation_started_at = run.token, monotonic() - 10
    sealed = {**plan.to_dict(), 'digest': plan.digest()}
    spool.write_document(run, 'plan', sealed)
    anchor_run(run)
    commands = []

    class FixtureConnection:
        def __init__(self, socket_path):
            assert socket_path == 'fixture-socket'

        def get(self, *, command):
            commands.append(command)
            return json.dumps(outputs[command])

    monkeypatch.setattr(observe_action, 'Connection', FixtureConnection)
    fragments = []
    for device in order or plan.devices:
        if device in skip:
            continue
        observer = action(observe_action, monkeypatch)
        observer._task.delegate_to = device
        observer._connection = SimpleNamespace(socket_path='fixture-socket')
        observer.run()
        anchor_run(run)
        fragments.append(spool.read_anchored(run, observing.observation_document_name(device)))
    sealed = spool.read_document(run, 'plan')
    result = deciding.reconcile(sealed, fragments)
    published = action(decide_action, monkeypatch).run()
    anchor_run(run)
    try:
        enforced = action(enforce_action, monkeypatch).run()['converg_status']
    except AnsibleError as error:
        enforced = str(error)
    return SimpleNamespace(plan=plan, sealed=sealed, fragments=fragments, result=result,
                           enforced=enforced, commands=commands, published=published)


def finding(result, plan, device=DEPENDENT):
    ids = {item.obligation_id for item in plan.obligations if item.device == device}
    return [item for item in result.findings if item.obligation_id in ids]
