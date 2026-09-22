"""Preservation must use the observed obligation's category and complete cell."""
from copy import deepcopy
from dataclasses import replace
from types import SimpleNamespace

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import (
    adapters,
    artifact,
    categories,
    classify,
    packs,
    preservation,
    verdict,
)
from ansible_collections.converg.verify.plugins.plugin_utils import (
    contract as c,
)
from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp
from ansible_collections.converg.verify.plugins.plugin_utils.records import (
    CapturedTask,
    Observation,
)
from test_contract import declaration
from test_preservation import context, obligation, observation, report
from test_seal_logic import bgp_task


@pytest.fixture
def probe(monkeypatch):
    base = declaration()
    cells = (c.Cell.from_dict({'partition': 'one'}), c.Cell.from_dict({'partition': 'two'}))
    fields = (c.FactField('healthy', c.Role.STATE, lambda value: type(value) is bool),
              c.FactField('elapsed', c.Role.WITNESS, lambda value: type(value) is int))

    def decode(device, value, cell):
        return c.FamilyFacts(tuple(c.FactRecord(c.SubjectKey(device, cell, key), fields, values)
                                  for key, values in value['subjects'].items()))

    def bounds(fact, skew):
        elapsed = fact.values.get('elapsed')
        return (elapsed - 3, elapsed + 3) if type(elapsed) is int else None

    category = replace(
        base, fields=fields, health=c.Health('healthy', True), witness=c.Witness('elapsed', bounds),
        reads=tuple(c.FamilyRead(platform, 'probe', cell, 'show probe', True, platform == bgp.IOS)
                    for platform in (bgp.EOS, bgp.IOS) for cell in cells), decode=decode,
        preservation=lambda cell, count: (
            f"{'subjects' if count is None else str(count) + ' subjects'} present at read "
            f"outside transcript intent in partition {cell.to_dict()['partition']}"))
    monkeypatch.setitem(categories.REGISTRY, category.name, category)
    return category


def probe_input(probe, partition='one', *, healthy=False, elapsed=5):
    item = replace(obligation(), category=probe.name,
                   cell=c.Cell.from_dict({'partition': partition}),
                   obligation_id='bbbbbbbbbbbbbbbb' if partition == 'one' else 'cccccccccccccccc')
    values = {'subjects': {'10.100.0.3': {'healthy': healthy, 'elapsed': elapsed}}}
    obs = replace(observation(), obligation_id=item.obligation_id,
                  value=values, sample_values=[values])
    return item, obs


def test_two_categories_and_cells_keep_populations_separate(probe):
    first, read_one = probe_input(probe)
    second, read_two = probe_input(probe, 'two')
    bgp_item = obligation()
    named = [bgp_item.subject, c.SubjectKey(first.device, first.cell, '10.100.0.3')]
    ctx = {**context(), 'subjects': [subject.to_dict() for subject in named],
           'excluded': {'ios-01': ['10.100.0.2', '10.100.0.3']}}
    result = preservation.evaluate(ctx, ['ios-01'], [read_two, observation(), read_one],
                                   [first, bgp_item, second])
    assert [(item.get('partition'), item['status']) for item in result['findings']] == [
        (None, 'PRESERVED'), ('two', 'REFUTED')]
    assert result['counts'] == {'preserved': 1, 'reestablished': 0, 'unknown': 0, 'refuted': 1}
    assert len(result['cells']) == 3
    assert 'partition one' in result['scope'] and 'partition two' in result['scope']
    decision = preservation.apply(verdict.Verdict('PASS', 'intent met'), result)
    assert decision.status == 'FAIL'
    assert decision.codes == ['PRESERVATION_REFUTED']
    assert '1 session present at read outside transcript intent in ipv4 unicast' in decision.summary
    assert '0 subjects present at read outside transcript intent in partition two' in decision.summary


@pytest.mark.parametrize('healthy,elapsed,status', [
    (True, 100, 'PRESERVED'), (False, 100, 'PRESERVED'),
    (True, 5, 'REESTABLISHED'), (False, 5, 'REFUTED'), (False, 20, 'UNKNOWN'),
])
def test_preservation_without_bgp_uses_declared_health_and_witness(probe, monkeypatch,
                                                               healthy, elapsed, status):
    monkeypatch.delitem(categories.REGISTRY, 'bgp')
    item, obs = probe_input(probe, healthy=healthy, elapsed=elapsed)
    result = preservation.evaluate(context(), ['ios-01'], [obs], [item])
    finding = result['findings'][0]
    assert finding['partition'] == 'one' and 'afi' not in finding
    assert finding['status'] == status
    assert finding['evidence']['state'] is healthy
    assert finding['evidence']['age'] == elapsed
    preservation.validate_result(result, 'FAIL' if status == 'REFUTED' else 'PASS',
                                 ['PRESERVATION_REFUTED'] if status == 'REFUTED' else [])


@pytest.mark.parametrize('reason', sorted(preservation.REASON_TEXT))
def test_other_category_refutation_cannot_be_relabelled_unknown(probe, reason):
    item, obs = probe_input(probe)
    result = preservation.evaluate(context(), ['ios-01'], [obs], [item])
    assert result['findings'][0]['status'] == 'REFUTED'
    result['findings'][0].update(status='UNKNOWN', in_scope=False, exclusion_reason=reason)
    result['counts'].update(refuted=0, unknown=1)
    with pytest.raises(ValueError, match='contradicts its retained witness'):
        preservation.validate_result(result, 'PASS', [])


@pytest.mark.parametrize('change', ['missing_id', 'wrong_device', 'missing_cell'])
def test_unresolved_observation_is_unknown_and_is_never_dropped(change):
    obs = observation()
    item = obligation()
    if change == 'missing_id':
        obs = Observation(**{**obs.to_dict(), 'obligation_id': 'bbbbbbbbbbbbbbbb'})
    elif change == 'wrong_device':
        item = replace(item, device='ios-02')
    else:
        item = replace(item, cell=None)
    result = preservation.evaluate(context(), ['ios-01'], [obs], [item])
    assert result['findings']
    assert all(finding['status'] == 'UNKNOWN' for finding in result['findings'])
    assert any('no matching obligation cell' in finding['detail'] for finding in result['findings'])
    assert all(finding['exclusion_reason'] == 'unread_cell' for finding in result['findings'])
    assert result['counts']['unknown'] == len(result['findings'])
    assert result['cells'] == []
    preservation.validate_result(result, 'PASS', [])


def test_unresolved_read_cannot_hide_a_refuted_read_on_the_same_device(probe):
    item, obs = probe_input(probe)
    unresolved = Observation(**{**observation().to_dict(), 'obligation_id': 'dddddddddddddddd'})
    result = preservation.evaluate(context(), ['ios-01'], [unresolved, obs], [item])
    assert result['counts']['refuted'] == result['counts']['unknown'] == 1
    assert preservation.apply(verdict.Verdict('PASS', 'intent met'), result).status == 'FAIL'


def test_each_missing_cell_read_remains_unknown(probe):
    first, obs = probe_input(probe)
    second, _ = probe_input(probe, 'two')
    result = preservation.evaluate({**context(), 'excluded': {}, 'subjects': []}, ['ios-01'],
                                   [obs], [first, second])
    assert [(f['partition'], f['status']) for f in result['findings']] == [
        ('one', 'REFUTED'), ('two', 'UNKNOWN')]
    assert result['findings'][1]['exclusion_reason'] == 'unread_cell'


def test_legacy_exclusions_cannot_cross_multiple_cells(probe):
    item, obs = probe_input(probe)
    with pytest.raises(ValueError, match='exclusions do not identify their cells'):
        preservation.evaluate(context(), ['ios-01'], [observation(), obs], [obligation(), item])


def test_duplicate_obligation_identity_cannot_choose_a_cell(probe):
    first, obs = probe_input(probe)
    second = replace(first, cell=c.Cell.from_dict({'partition': 'two'}))
    with pytest.raises(ValueError, match='duplicate preservation obligation identity'):
        preservation.evaluate(context(), ['ios-01'], [obs], [first, second])


def test_repeated_obligations_for_one_cell_count_the_population_once(probe):
    first, obs = probe_input(probe)
    second = replace(first, obligation_id='cccccccccccccccc')
    duplicate = Observation(**{**obs.to_dict(), 'obligation_id': second.obligation_id})
    result = preservation.evaluate(context(), ['ios-01'], [obs, duplicate], [first, second])
    assert result['counts']['refuted'] == 1
    assert len(result['cells']) == 1


def test_transcript_projects_names_from_every_cell(probe, monkeypatch):
    subjects = (obligation().subject, c.SubjectKey('ios-01', probe.reads[0].cell, 'probe-key'))
    task = bgp_task(1, 'ios-01', '10.100.0.2', '65002', '65001')
    adapter = SimpleNamespace(subject_keys=lambda device, fields: subjects)
    monkeypatch.setattr(adapters, 'for_action', lambda action: adapter)
    monkeypatch.setattr(classify, 'classify', lambda task, hosts: SimpleNamespace(
        klass=classify.SUPPORTED_CONFIG))
    task.update(start_status='paired', started_monotonic=10, ended_monotonic=20)
    result = preservation.transcript_context([CapturedTask(**task)], {}, True)
    assert result['excluded'] == {'ios-01': ['10.100.0.2', 'probe-key']}
    assert {c.SubjectKey.from_dict(value) for value in result['subjects']} == set(subjects)
    assert preservation._context_valid(result)
    corrupted = deepcopy(result)
    corrupted['excluded']['ios-01'].remove('probe-key')
    assert not preservation._context_valid(corrupted)


@pytest.mark.parametrize('platform', [bgp.IOS, bgp.EOS])
def test_platform_pack_uses_the_supplied_category_and_cell(probe, platform):
    pack = packs.for_platform(platform)
    cell = c.Cell.from_dict({'partition': 'two'})
    _, obs = probe_input(probe, 'two')
    read = pack.family_read(probe, cell)
    assert read.platform == platform and read.cell == cell and read.command == 'show probe'
    facts = pack.facts('router', obs.value, probe, cell)
    assert facts.records[0].subject == c.SubjectKey('router', cell, '10.100.0.3')
    assert facts.records[0].values == {'healthy': False, 'elapsed': 5}
    with pytest.raises(ValueError, match='uncertified read cell or platform'):
        pack.family_read(probe, bgp.CELL)


def test_bgp_scope_and_counted_summary_are_byte_identical():
    assert bgp.CATEGORY.describe_preservation(bgp.CELL) == (
        'sessions present at read outside transcript intent in ipv4 unicast (default vrf)')
    assert report()['scope'] == (
        'sessions present at read outside transcript intent in ipv4 unicast (default vrf)')
    assert preservation.summary_scope(report()) == (
        'preservation proven for 1 session present at read outside transcript intent in '
        'ipv4 unicast (default vrf) over the change window; '
        'not covered: deletions, other cells, other devices')
    assert preservation.summary_scope(report(ctx={**context(), 'excluded': {'ios-01': ['10.100.0.3']}})) == (
        'preservation proven for 0 sessions present at read outside transcript intent in '
        'ipv4 unicast (default vrf) over the change window; '
        'not covered: deletions, other cells, other devices')


@pytest.mark.parametrize('renderer', [None, lambda cell, count: '', lambda cell, count: ' ',
                                     lambda cell, count: None, lambda cell, count: 1])
def test_category_must_name_its_preservation_scope(probe, monkeypatch, renderer):
    category = replace(probe, preservation=renderer)
    monkeypatch.setitem(categories.REGISTRY, category.name, category)
    item, obs = probe_input(category)
    with pytest.raises(ValueError, match='preservation scope description'):
        category.describe_preservation(item.cell)
    with pytest.raises(ValueError, match='preservation scope description'):
        preservation.evaluate(context(), ['ios-01'], [obs], [item])


def test_scope_cannot_switch_the_category_of_a_retained_refutation(probe):
    item, obs = probe_input(probe)
    result = preservation.evaluate(context(), ['ios-01'], [obs], [item])
    result['scope'] = bgp.CATEGORY.describe_preservation(bgp.CELL)
    result['findings'][0].update(status='UNKNOWN', in_scope=False,
                                 exclusion_reason='no_certified_age_witness')
    result['counts'].update(refuted=0, unknown=1)
    with pytest.raises(ValueError, match='preservation cell'):
        preservation.validate_result(result, 'PASS', [])


def test_obligation_publisher_accepts_only_its_own_category_cells(probe):
    # Keep the existing kind and IPv4 key to isolate the one schema check in this pass.
    item, _ = probe_input(probe)
    artifact._validate_obligation(item.to_dict(), 0)
    for cell in (bgp.CELL, c.Cell.from_dict({'partition': 'undeclared'}),
                 c.Cell.from_dict({'partition': ['one']}), c.Cell()):
        with pytest.raises(artifact.ArtifactError, match='unsupported obligation cell'):
            artifact._validate_obligation(replace(item, cell=cell).to_dict(), 0)
    with pytest.raises(artifact.ArtifactError, match='unsupported obligation cell'):
        artifact._validate_obligation(replace(obligation(), cell=item.cell).to_dict(), 0)


def test_cell_dimensions_must_match_completely_when_categories_overlap(probe, monkeypatch):
    cell = c.Cell.from_dict({'vrf': 'default'})
    category = replace(probe, cells=('vrf',),
                       reads=tuple(replace(read, cell=cell) for read in probe.reads),
                       preservation=lambda cell, count: (
                           f"{'probe subjects' if count is None else str(count) + ' probe subjects'} "
                           f"present at read outside transcript intent in vrf {cell.to_dict()['vrf']}"))
    monkeypatch.setitem(categories.REGISTRY, category.name, category)
    item, obs = probe_input(category, healthy=True, elapsed=100)
    item = replace(item, cell=cell)
    result = preservation.evaluate({**context(), 'subjects': [], 'excluded': {}}, ['ios-01'],
                                   [observation(), obs], [obligation(), item])
    assert result['counts']['preserved'] == 2
    preservation.validate_result(result, 'PASS', [])
    summary = preservation.summary_scope(result)
    assert '1 session present at read' in summary
    assert '1 probe subjects present at read' in summary
    assert '2 probe subjects' not in summary
