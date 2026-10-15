"""Rows that read another family: evidence references and derived expectations."""
import json
from dataclasses import replace

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import (
    contract as c,
)
from ansible_collections.converg.verify.plugins.plugin_utils import (
    engine,
    planning,
    preservation,
    spool,
)
from ansible_collections.converg.verify.plugins.plugin_utils.facts import FactIndex
from joint_gate import (
    CELL,
    DEP_READ,
    SRC_READ,
    execute,
    finding,
    fragments_for,
    install,
    plan_for,
    tasks,
)


@pytest.fixture(autouse=True)
def close_spool():
    spool.close_run()
    yield
    spool.close_run()
    spool.clear_capture_failure()


def values(source, dependent):
    return {'alpha': {SRC_READ: source}, 'beta': {DEP_READ: dependent}}


@pytest.mark.parametrize('state, status', [('up', 'PASS'), ('down', 'FAIL')])
def test_same_key_evidence(monkeypatch, tmp_path, state, status):
    install(monkeypatch)
    # The member's own record says the opposite, so only the referenced record can decide.
    own = 'down' if state == 'up' else 'up'
    result, plan = execute(monkeypatch, tmp_path, tasks('same'),
                           values({'a': {'state': state}}, {'a': {'state': own}}))
    assert result.status == status
    if status == 'FAIL':
        assert result.codes == ['STATE_MISMATCH']
        assert finding(result, plan)[0].detail.startswith('the source record is not up')


@pytest.mark.parametrize('bound, status', [('acl1', 'PASS'), ('acl9', 'FAIL')])
def test_every_record_with_derived_one_of(monkeypatch, tmp_path, bound, status):
    install(monkeypatch)
    result, plan = execute(monkeypatch, tmp_path, tasks('defined', source_keys=('acl1',)),
                           values({'acl1': {}, 'acl2': {}}, {'a': {'bound': bound}}))
    assert result.status == status
    if status == 'FAIL':
        assert result.codes == ['STATE_MISMATCH']
        assert 'observed bound: "acl9"' in finding(result, plan)[0].detail


@pytest.mark.parametrize('state, status', [('up', 'PASS'), ('down', 'FAIL')])
def test_literal_key_evidence(monkeypatch, tmp_path, state, status):
    install(monkeypatch)
    result, _plan = execute(monkeypatch, tmp_path, tasks('literal', source_keys=('system',)),
                            values({'system': {'state': state}}, {'a': {}}))
    assert result.status == status


def test_reference_unavailable_without_the_referenced_fragment(monkeypatch, tmp_path):
    install(monkeypatch)
    result, plan = execute(monkeypatch, tmp_path, tasks('same'), values({'a': {'state': 'up'}}, {'a': {}}),
                           skip=('alpha',))
    assert result.status == 'FAIL'
    joint = finding(result, plan)[0]
    assert joint.code == 'EVIDENCE_UNAVAILABLE'
    assert 'unreadable (reference_unavailable)' in joint.detail
    assert 'no complete jsrc facts on alpha' in joint.detail


def test_reference_unavailable_when_not_enumerated(monkeypatch, tmp_path):
    install(monkeypatch)
    incomplete = c.ParseResult({'a': {'state': 'up'}}, (c.Unreadable('', None, 'unplaceable_line', 'cut', 'all'),))
    plan = plan_for(tasks('same'))
    index = FactIndex(plan.reads, [], plan.obligations)
    from ansible_collections.converg.verify.plugins.plugin_utils.records import (
        Acquisition,
        Observation,
    )
    from read_fixtures import timing
    observations = [Observation(item.read, item.device, 'cisco.ios', '0.1.0', (Acquisition(
        0, incomplete if item.device == 'alpha' else {'a': {}}, timing(5, 5.1)),)) for item in plan.reads]
    index.update(observations)
    dependent = next(item for item in plan.obligations if item.device == 'beta')
    outcome = engine.evaluate_row(dependent.rows[0], index.history(dependent)[-1].family.get(dependent.subject), index)
    assert outcome.status is c.RowStatus.UNKNOWN and outcome.reason == 'reference_unavailable'


@pytest.mark.parametrize('source_enumerates, code', [(True, 'STATE_MISMATCH'), (False, 'INTEGRITY_FAILED')])
def test_missing_referenced_record(monkeypatch, tmp_path, source_enumerates, code):
    install(monkeypatch, source_enumerates=source_enumerates)
    result, plan = execute(monkeypatch, tmp_path, tasks('same', source_keys=('z',)),
                           values({'z': {'state': 'up'}}, {'a': {}}))
    assert result.status == 'FAIL'
    assert finding(result, plan)[0].code == code


def test_interval_ceiling_on_a_joint_row_is_refused_at_derivation(monkeypatch):
    install(monkeypatch)
    plan = plan_for(tasks('interval'))
    assert [code for code, _detail in plan.problems] == ['INTEGRITY_FAILED']
    assert 'cannot license an interval' in plan.problems[0][1]
    kind = c.ClaimKind('jdep.held', (DEP_READ,), temporal=True)
    row = c.Row(c.SubjectKey('beta', CELL, 'a'), 'state', c.Equals('up'), c.Polarity.ASSERTED, 'stable',
                'interval', DEP_READ, witness='age', evidence=c.Ref('alpha', 'jsrc', CELL, None, 'state'))
    with pytest.raises(ValueError, match='cannot license an interval'):
        kind.check_rows((row,))


@pytest.mark.parametrize('shape, text', [('nested', 'did not return a plain expectation'),
                                         ('undeclared', 'no declared function')])
def test_derived_function_result_is_checked(monkeypatch, tmp_path, shape, text):
    install(monkeypatch)
    result, plan = execute(monkeypatch, tmp_path, tasks(shape, source_keys=('acl1',)),
                           values({'acl1': {}}, {'a': {'bound': 'acl1'}}))
    joint = finding(result, plan)[0]
    assert joint.code == 'INTEGRITY_FAILED'
    assert text in joint.detail


@pytest.mark.parametrize('source_enumerates, status, code', [
    (True, 'PASS', None), (False, 'FAIL', 'INTEGRITY_FAILED')])
def test_joint_absence_needs_enumeration(monkeypatch, tmp_path, source_enumerates, status, code):
    install(monkeypatch, source_enumerates=source_enumerates)
    result, plan = execute(monkeypatch, tmp_path, tasks('withdrawn', source_keys=('z',)),
                           values({'z': {}}, {'a': {}}))
    assert result.status == status
    assert finding(result, plan)[0].code == code
    if code:
        assert 'subject absence needs an enumerating read' in finding(result, plan)[0].detail


def test_joint_absence_refuted_when_the_referenced_record_remains(monkeypatch, tmp_path):
    install(monkeypatch)
    result, plan = execute(monkeypatch, tmp_path, tasks('withdrawn', source_keys=('a',)),
                           values({'a': {}}, {'a': {}}))
    assert finding(result, plan)[0].code == 'STATE_MISMATCH'


@pytest.mark.parametrize('state, status', [('up', 'PASS'), ('down', 'FAIL')])
def test_set_row_evidence(monkeypatch, tmp_path, state, status):
    install(monkeypatch)
    result, _plan = execute(monkeypatch, tmp_path, tasks('members', keys=('a',), source_keys=('a',)),
                           values({'a': {'state': state}}, {'a': {}}))
    assert result.status == status


def test_referenced_members_are_named_in_the_reference_family(monkeypatch, tmp_path):
    install(monkeypatch)
    result, _plan = execute(monkeypatch, tmp_path, tasks('members', keys=('a',), source_keys=('x',)),
                           values({'x': {'state': 'up'}, 'a': {'state': 'up'}, 'q': {'state': 'up'}}, {'a': {}}),
                           preservation=True)
    survivors = {item['peer'] for item in result.preservation['findings'] if item['device'] == 'alpha'}
    assert survivors == {'q'}
    # The same rule at the other end: z, which the joint row read at the baseline, is named there too,
    # while w, deleted and never read by it, is reported.
    assert baseline_survivors(monkeypatch) == {'w'}


def baseline_index(plan, before, after):
    """A fact index with a pre-change baseline taken from the same sealed reads."""
    def observations(source, early=False):
        found = [obs for fragment in fragments_for(plan, source) for obs in fragment['observations']]
        for acquisition in (item for obs in found for item in obs['rounds']) if early else ():
            # The baseline is read before the change starts; the final rounds after it.
            acquisition['timing'] = timing(0.1, 0.2)
        return found
    from ansible_collections.converg.verify.plugins.plugin_utils.records import Observation
    from read_fixtures import timing
    return FactIndex(plan.reads, [Observation(**item) for item in observations(after)], plan.obligations,
                     baseline=[(plan.reads, [Observation(**item) for item in observations(before, early=True)])])


def baseline_survivors(monkeypatch):
    install(monkeypatch)
    plan = plan_for(tasks('members', keys=('a',), source_keys=('x',)), preservation=True)
    before = values({'x': {}, 'a': {}, 'z': {}, 'q': {}, 'w': {}}, {'a': {}, 'z': {}})
    after = values({'x': {}, 'a': {}, 'q': {}}, {'a': {}})
    index = baseline_index(plan, before, after)
    # A change start before the reads, so a baseline record missing at the end is a deletion finding.
    context = {**plan.preservation, 'started_monotonic': 1}
    report = preservation.evaluate(context, plan.devices, index, plan.obligations, planning.SamplingPolicy())
    # z was read by the joint row at the baseline, so it is a named subject, not a deletion.
    return {item['peer'] for item in report['findings'] if item['device'] == 'alpha'}


class Untouchable:
    def __getattr__(self, name):
        raise AssertionError(f'a row without a reference touched the index: {name}')


def test_rows_without_references_never_touch_the_index():
    fields = (c.FactField('key', c.Role.KEY, lambda value: True), c.FactField('state', c.Role.STATE, lambda value: True),
              c.FactField('present', c.Role.CONFIG, lambda value: True))
    subject = c.SubjectKey('beta', CELL, 'a')
    fact = c.FactRecord(subject, fields, {'key': 'a', 'state': 'up', 'present': True})
    for row in (c.Row(subject, 'state', c.Equals('up'), c.Polarity.ASSERTED, 'point', 'point', 'r'),
                c.Row(subject, 'state', c.OneOf({'down'}), c.Polarity.ASSERTED, 'point', 'points', 'r'),
                c.Row(subject, 'present', c.Equals(True), c.Polarity.ABSENT, 'point', 'point', 'r')):
        assert engine.evaluate_row(row, fact, Untouchable()) == engine.evaluate_row(row, fact)
        assert engine.evaluate_row(row, None, Untouchable()) == engine.evaluate_row(row, None)
    family = c.FamilyFacts((fact,))
    scoped = c.SetRow(c.Scope('beta', CELL), c.Quantifier.EACH, 'state', c.Equals('up'), c.Polarity.ASSERTED,
                      'point', 'point', 'r')
    assert engine.evaluate_set_row(scoped, family, Untouchable()) == engine.evaluate_set_row(scoped, family)


def test_joint_row_without_an_index_is_refused():
    subject = c.SubjectKey('beta', CELL, 'a')
    row = c.Row(subject, 'state', c.Equals('up'), c.Polarity.ASSERTED, 'point', 'point', 'r',
                evidence=c.Ref('alpha', 'jsrc', CELL, None, 'state'))
    fields = (c.FactField('key', c.Role.KEY, lambda value: True),)
    with pytest.raises(ValueError, match='needs the fact index'):
        engine.evaluate_row(row, c.FactRecord(subject, fields, {'key': 'a'}))


def test_references_round_trip_through_json():
    ref = c.Ref('alpha', 'jsrc', c.Cell((('vrf', 'blue'),)), None, 'state')
    derived = c.Derived('one_of', (c.Ref('alpha', 'jsrc', CELL, '*', 'key'), ref))
    subject = c.SubjectKey('beta', CELL, 'a')
    row = c.Row(subject, 'bound', derived, c.Polarity.ASSERTED, 'point', 'point', 'r', evidence=ref)
    scoped = c.SetRow(c.Scope('beta', CELL), c.Quantifier.EACH, 'state', c.Equals('up'), c.Polarity.ASSERTED,
                      'point', 'point', 'r', evidence=replace(ref, key='system'))
    for item in (row, scoped):
        wire = json.loads(json.dumps(item.to_dict()))
        assert c.row_from_dict(wire) == item
        assert c.row_from_dict(wire).to_dict() == wire
    assert c.expectation_from_dict(json.loads(json.dumps(derived.to_dict()))) == derived
    assert 'evidence' not in c.Row(subject, 'state', c.Equals('up'), c.Polarity.ASSERTED, 'point', 'point',
                                   'r').to_dict()
    assert 'evidence' not in replace(scoped, evidence=None).to_dict()
    with pytest.raises(ValueError):
        c.Ref('alpha', 'jsrc', CELL, '', 'state')
    with pytest.raises(ValueError):
        c.Derived('one_of', ())


def test_reference_unavailable_is_an_unreadable_reason():
    assert 'reference_unavailable' in c.UNREADABLE_REASONS
