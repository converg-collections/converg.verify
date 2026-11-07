"""Preservation must use the observed obligation's category and complete cell."""
from collections.abc import Mapping
from copy import deepcopy
from dataclasses import replace
from types import SimpleNamespace

import pytest
from ansible.errors import AnsibleError
from ansible_collections.converg.verify.plugins.plugin_utils import (
    adapters,
    artifact,
    bindings,
    categories,
    classify,
    planning,
    preservation,
    verdict,
)
from ansible_collections.converg.verify.plugins.plugin_utils import (
    contract as c,
)
from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp
from ansible_collections.converg.verify.plugins.plugin_utils.packs import eos, ios
from ansible_collections.converg.verify.plugins.plugin_utils.records import (
    CapturedTask,
    Observation,
)
from read_fixtures import preservation_evaluate, record
from test_contract import declaration, duration, probe_source
from test_deciding import action, enforce_action, stored_run
from test_preservation import context, integrated, obligation, observation, report
from test_seal_logic import bgp_task

pytestmark = pytest.mark.usefixtures("synthetic_negative_witness")


@pytest.fixture
def probe(monkeypatch):
    base = declaration()
    cells = (c.Cell.from_dict({'partition': 'one'}), c.Cell.from_dict({'partition': 'two'}))
    fields = (c.FactField('healthy', c.Role.STATE, lambda value: type(value) is bool),
              c.FactField('elapsed', c.Role.WITNESS, lambda value: isinstance(value, Mapping)))

    def decode(device, value, cell):
        return c.FamilyFacts(tuple(c.FactRecord(c.SubjectKey(device, cell, key), fields, values)
                                  for key, values in value['probe.subjects']['subjects'].items()))

    # The probe keeps BGP's session kind so its obligations reuse the BGP fixtures.
    category = replace(
        base, fields=fields, decode=decode,
        kinds=(c.ClaimKind(bgp.SESSION_ESTABLISHED, ('probe.subjects',), temporal=True),),
        preservation=c.PreservationSpec(
            c.Health('healthy', c.Equals(True)), 'elapsed',
            lambda cell, count: (
                f"{'subjects' if count is None else str(count) + ' subjects'} present at read "
                f"outside transcript intent in partition {cell.to_dict()['partition']}")))
    monkeypatch.setitem(categories.REGISTRY, category.name, category)
    for platform in (eos.PLATFORM.platform, ios.PLATFORM.platform):
        binding = c.Binding(category.name, platform, tuple(
            c.Read('probe.subjects', cell, 'show probe', lambda raw: {}, True,
                   ('elapsed',) if platform == ios.PLATFORM.platform else (), enumerates=True)
            for cell in cells), (), {}, witnesses=(replace(probe_source(), name="elapsed"),))
        monkeypatch.setitem(bindings.REGISTRY, (category.name, platform), binding)
    return category


def probe_input(probe, partition='one', *, healthy=False, elapsed=5):
    from ansible_collections.converg.verify.plugins.plugin_utils.records import ReadInstance
    cell = (c.Cell.from_dict({'partition': partition}) if probe.cells == ('partition',)
            else bindings.for_category(probe.name)[0].reads[0].cell)
    declared = bindings.read_for(ios.PLATFORM.platform, 'probe.subjects', cell)
    read = ReadInstance.create('ios-01', ios.PLATFORM.platform, declared.read_id, cell, {}, declared.command)
    item = replace(obligation(), category=probe.name, cell=cell, reads=(read.read,),
                   obligation_id='bbbbbbbbbbbbbbbb' if partition == 'one' else 'cccccccccccccccc')
    values = {'subjects': {'10.100.0.3': {'healthy': healthy, 'elapsed': duration(elapsed)}}}
    obs = record(values, count=1, bracket=observation().rounds[-1].timing, read=read)
    return item, obs


def test_two_categories_and_cells_keep_populations_separate(probe):
    first, read_one = probe_input(probe)
    second, read_two = probe_input(probe, 'two')
    bgp_item = obligation()
    named = [bgp_item.subject, c.SubjectKey(first.device, first.cell, '10.100.0.3')]
    ctx = {**context(), 'subjects': [subject.to_dict() for subject in named],
           'excluded': {'ios-01': ['10.100.0.2', '10.100.0.3']}}
    result = preservation_evaluate(ctx, ['ios-01'], [read_two, observation(), read_one],
                                   [first, bgp_item, second])
    assert [(item.get('partition'), item['status']) for item in result['findings']] == [
        (None, 'PRESERVED'), ('two', 'REFUTED')]
    assert result['counts'] == {"healthy_at_read": 0, 'preserved': 1, 'reestablished': 0, 'unknown': 0, 'refuted': 1}
    assert len(result['cells']) == 3
    assert 'partition one' in result['scope'] and 'partition two' in result['scope']
    decision = preservation.apply(verdict.Verdict('PASS', 'intent met'), result)
    assert decision.status == 'FAIL'
    assert decision.codes == ['PRESERVATION_REFUTED']
    assert '1 session present at read outside transcript intent in ipv4 unicast' in decision.summary
    # The summary names the shared reason once with its cell count; the report keeps both cells.
    assert ('preservation evaluated for subjects present at read outside transcript intent in partition one '
            '(and 1 more cell)') in decision.summary
    assert 'partition two' not in decision.scope['preservation']


@pytest.mark.parametrize('healthy,elapsed,status', [
    (True, 100, 'PRESERVED'), (False, 100, 'PRESERVED'),
    (True, 5, 'REESTABLISHED'), (False, 5, 'REFUTED'), (False, 20, 'UNKNOWN'),
])
def test_preservation_without_bgp_uses_declared_health_and_witness(probe, monkeypatch,
                                                               healthy, elapsed, status):
    monkeypatch.setattr(categories, 'REGISTRY', {name: value for name, value in categories.REGISTRY.items() if name != 'bgp'})
    item, obs = probe_input(probe, healthy=healthy, elapsed=elapsed)
    result = preservation_evaluate(context(), ['ios-01'], [obs], [item])
    finding = result['findings'][0]
    assert finding['partition'] == 'one' and 'afi' not in finding
    assert finding['category'] == probe.name
    assert finding['status'] == status
    assert finding['evidence']['state'] is healthy
    assert finding['evidence']['age'] == duration(elapsed)
    preservation.validate_result(result, 'FAIL' if status == 'REFUTED' else 'PASS',
                                 ['PRESERVATION_REFUTED'] if status == 'REFUTED' else [])


@pytest.mark.parametrize('reason', sorted(preservation.REASON_TEXT))
def test_other_category_refutation_cannot_be_relabelled_unknown(probe, reason):
    item, obs = probe_input(probe)
    result = preservation_evaluate({**context(), 'subjects': [obligation().subject.to_dict()]}, ['ios-01'], [obs], [item])
    assert result['findings'][0]['status'] == 'REFUTED'
    result['findings'][0].update(status='UNKNOWN', evidence_scope='none', in_scope=False, exclusion_reason=reason)
    result['counts'].update(refuted=0, unknown=1)
    with pytest.raises(ValueError, match='contradicts its retained witness'):
        preservation.validate_result(result, 'PASS', [])


@pytest.mark.parametrize('change', ['missing_id', 'wrong_device', 'missing_cell'])
def test_unresolved_observation_is_unknown_and_is_never_dropped(change):
    obs = observation()
    item = obligation()
    if change == 'missing_id':
        obs = Observation(**{**obs.to_dict(), 'read': 'bbbbbbbbbbbbbbbb'})
    elif change == 'wrong_device':
        item = replace(item, device='ios-02')
    else:
        item = replace(item, cell=None)
    ctx = {**context(), 'subjects': [obligation().subject.to_dict()]}
    result = preservation_evaluate(ctx, ['ios-01'], [obs], [item])
    assert result['findings']
    assert all(finding['status'] == 'UNKNOWN' for finding in result['findings'])
    assert any('no matching obligation cell' in finding['detail'] for finding in result['findings'])
    assert all(finding['category'] is None for finding in result['findings']
               if 'no matching obligation cell' in finding['detail'])
    assert all(finding['exclusion_reason'] == 'unread_cell' for finding in result['findings'])
    assert result['counts']['unknown'] == len(result['findings'])
    assert result['cells'] == []
    preservation.validate_result(result, 'PASS', [])


def test_unresolved_read_cannot_hide_a_refuted_read_on_the_same_device(probe):
    item, obs = probe_input(probe)
    unresolved = Observation(**{**observation().to_dict(), 'read': 'dddddddddddddddd'})
    result = preservation_evaluate(context(), ['ios-01'], [unresolved, obs], [item])
    assert result['counts']['refuted'] == result['counts']['unknown'] == 1
    assert preservation.apply(verdict.Verdict('PASS', 'intent met'), result).status == 'FAIL'


def test_each_missing_cell_read_remains_unknown(probe):
    first, obs = probe_input(probe)
    second, _ = probe_input(probe, 'two')
    result = preservation_evaluate({**context(), 'excluded': {}, 'subjects': []}, ['ios-01'],
                                   [obs], [first, second])
    assert [(f['partition'], f['status']) for f in result['findings']] == [
        ('one', 'REFUTED'), ('two', 'UNKNOWN')]
    assert result['findings'][1]['exclusion_reason'] == 'unread_cell'
    assert all(finding['category'] == probe.name for finding in result['findings'])


def test_legacy_exclusions_cannot_cross_multiple_cells(probe):
    item, obs = probe_input(probe)
    with pytest.raises(ValueError, match='exclusions do not identify their cells'):
        preservation_evaluate(context(), ['ios-01'], [observation(), obs], [obligation(), item])


def test_duplicate_obligation_identity_cannot_choose_a_cell(probe):
    first, obs = probe_input(probe)
    second = replace(first, cell=c.Cell.from_dict({'partition': 'two'}))
    with pytest.raises(ValueError, match='duplicate preservation obligation identity'):
        preservation_evaluate(context(), ['ios-01'], [obs], [first, second])


def test_repeated_obligations_for_one_cell_count_the_population_once(probe):
    first, obs = probe_input(probe)
    second = replace(first, obligation_id='cccccccccccccccc')
    result = preservation_evaluate(context(), ['ios-01'], [obs], [first, second])
    assert result['counts']['refuted'] == 1
    assert len(result['cells']) == 1


def test_transcript_projects_names_from_every_cell(probe, monkeypatch):
    subjects = (obligation().subject, c.SubjectKey('ios-01', bindings.for_category(probe.name)[0].reads[0].cell, 'probe-key'))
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


@pytest.mark.parametrize('platform', [ios.PLATFORM.platform, eos.PLATFORM.platform])
def test_seal_uses_the_supplied_category_and_cell(probe, platform, monkeypatch):
    cell = c.Cell.from_dict({'partition': 'two'})
    item, obs = probe_input(probe, 'two')
    device = 'ios-01' if platform == ios.PLATFORM.platform else 'eos-01'
    item = replace(item, device=device)
    monkeypatch.setattr(planning.obligations_module, 'derive', lambda intents: [item])
    task = bgp_task(1, device, '10.100.0.2', '65002', '65001')
    hosts = {device: {'ansible_network_os': platform}}
    plan = planning.build_plan([task], hosts)
    assert len(plan.reads) == 1
    read = plan.reads[0]
    assert read.platform == platform and read.cell == cell and read.command == 'show probe'
    facts = probe.decode('router', {'probe.subjects': obs.rounds[-1].value}, cell)
    assert facts.records[0].subject == c.SubjectKey('router', cell, '10.100.0.3')
    assert facts.records[0].values == {'healthy': False, 'elapsed': duration(5)}
    monkeypatch.setattr(planning.obligations_module, 'derive',
                        lambda intents: [replace(item, cell=bgp.CELL)])
    failed = planning.build_plan([task], hosts)
    assert failed.reads == []
    assert failed.problems[0][0] == 'INTEGRITY_FAILED'


def test_bgp_scope_and_counted_summary_are_byte_identical():
    assert bgp.CATEGORY.preservation.scope(bgp.CELL) == (
        'sessions present at read outside transcript intent in ipv4 unicast (default vrf)')
    assert report()['scope'] == (
        'sessions present at read outside transcript intent in ipv4 unicast (default vrf)')
    assert preservation.summary_scope(report()) == (
        'preservation proven for 1 session present at read outside transcript intent in '
        'ipv4 unicast (default vrf) over the change window; '
        'deletions not covered on ios-01: no baseline; '
        'add the converg.verify.baseline play before the first change; not covered: other cells, other devices')
    assert preservation.summary_scope(report(ctx={**context(), 'excluded': {'ios-01': ['10.100.0.3']}})) == (
        'preservation evaluated for sessions present at read outside transcript intent in '
        'ipv4 unicast (default vrf); '
        'deletions not covered on ios-01: no baseline; '
        'add the converg.verify.baseline play before the first change; not covered: other cells, other devices')


@pytest.mark.parametrize('renderer', [None, lambda cell, count: '', lambda cell, count: ' ',
                                     lambda cell, count: None, lambda cell, count: 1])
def test_category_must_name_its_preservation_scope(probe, monkeypatch, renderer):
    if renderer is None:
        # A preservation claim cannot be declared without a scope description.
        with pytest.raises(TypeError, match='preservation has no scope description'):
            replace(probe.preservation, describe=None)
        return
    category = replace(probe, preservation=replace(probe.preservation, describe=renderer))
    monkeypatch.setitem(categories.REGISTRY, category.name, category)
    item, obs = probe_input(category)
    with pytest.raises(ValueError, match='invalid scope description'):
        category.preservation.scope(item.cell)
    with pytest.raises(ValueError, match='invalid scope description'):
        preservation_evaluate(context(), ['ios-01'], [obs], [item])


def test_preservation_is_required():
    values = dict(declaration().__dict__)
    del values["preservation"]
    with pytest.raises(TypeError, match="preservation"):
        c.Category(**values)


def test_scope_cannot_switch_the_category_of_a_retained_refutation(probe):
    item, obs = probe_input(probe)
    result = preservation_evaluate(context(), ['ios-01'], [obs], [item])
    result['scope'] = bgp.CATEGORY.preservation.scope(bgp.CELL)
    result['findings'][0].update(status='UNKNOWN', evidence_scope='none', in_scope=False,
                                 exclusion_reason='no_certified_age_witness')
    result['counts'].update(refuted=0, unknown=1)
    with pytest.raises(ValueError, match='preservation cell'):
        preservation.validate_result(result, 'PASS', [])


def test_obligation_publisher_accepts_only_its_own_category_cells(probe):
    # Keep the existing kind and IPv4 key to isolate the one schema check in this pass.
    item, _ = probe_input(probe)
    artifact._validate_obligation(item.to_dict(), 0, {(item.device, item.reads[0])})
    for cell in (bgp.CELL, c.Cell.from_dict({'partition': 'undeclared'}),
                 c.Cell.from_dict({'partition': ['one']}), c.Cell()):
        with pytest.raises(artifact.ArtifactError, match='unsupported obligation cell'):
            artifact._validate_obligation(replace(item, cell=cell).to_dict(), 0, set())
    with pytest.raises(artifact.ArtifactError, match='unsupported obligation cell'):
        artifact._validate_obligation(replace(obligation(), cell=item.cell).to_dict(), 0, set())


def test_cell_dimensions_must_match_completely_when_categories_overlap(probe, monkeypatch):
    cell = c.Cell.from_dict({'vrf': 'default'})
    category = replace(probe, cells=('vrf',),
                       preservation=replace(probe.preservation, describe=lambda cell, count: (
                           f"{'probe subjects' if count is None else str(count) + ' probe subjects'} "
                           f"present at read outside transcript intent in vrf {cell.to_dict()['vrf']}")))
    for binding in bindings.for_category(probe.name):
        changed = replace(binding, reads=tuple(
            replace(read, cell=cell) for read in binding.reads))
        monkeypatch.setitem(bindings.REGISTRY, (binding.category, binding.platform), changed)
    monkeypatch.setitem(categories.REGISTRY, category.name, category)
    item, obs = probe_input(category, healthy=True, elapsed=100)
    item = replace(item, cell=cell)
    result = preservation_evaluate({**context(), 'subjects': [], 'excluded': {}}, ['ios-01'],
                                   [observation(), obs], [obligation(), item])
    assert result['counts']['preserved'] == 2
    preservation.validate_result(result, 'PASS', [])
    summary = preservation.summary_scope(result)
    assert '1 session present at read' in summary
    assert '1 probe subjects present at read' in summary
    assert '2 probe subjects' not in summary
    # A category with fewer dimensions must not accept a larger cell as its own.
    corrupted = deepcopy(result)
    corrupted['findings'][0].update(category=category.name, status='UNKNOWN', evidence_scope='none', in_scope=False,
                                     exclusion_reason='no_certified_age_witness')
    corrupted['counts'].update(preserved=1, unknown=1)
    with pytest.raises(ValueError, match='preservation cell'):
        preservation.validate_result(corrupted, 'PASS', [])


@pytest.fixture
def redirected_refutation(probe, monkeypatch):
    # Match cell and retained health fields so only evidence replay catches the
    # forged category, rather than rejecting an unrelated schema mismatch first.
    cell = c.Cell.from_dict({**bgp.CELL.to_dict(), 'vrf': 'probe'})
    category = replace(
        probe, cells=bgp.CATEGORY.cells,
        fields=(*probe.fields, next(field for field in bgp.CATEGORY.fields if field.name == 'state')),
        preservation=replace(probe.preservation, health=bgp.CATEGORY.preservation.health,
                             describe=lambda cell, count: (
            f"{'subjects' if count is None else str(count) + ' subjects'} present at read "
            f"outside transcript intent in vrf {cell.to_dict()['vrf']}")))
    for binding in bindings.for_category(probe.name):
        changed = replace(binding, reads=tuple(
            replace(read, cell=cell, witnesses=()) for read in binding.reads))
        monkeypatch.setitem(bindings.REGISTRY, (binding.category, binding.platform), changed)
    monkeypatch.setitem(categories.REGISTRY, category.name, category)
    decision, plan, frag = integrated('Idle', 5)
    result = decision.preservation
    finding = result['findings'][0]
    assert finding['status'] == 'REFUTED'
    retained = deepcopy(finding['evidence'])
    finding.update(**cell.to_dict(), status='UNKNOWN', evidence_scope='none', in_scope=False,
                   exclusion_reason='no_certified_age_witness')
    result['counts'].update(refuted=0, unknown=1)
    result['scope'] += '; ' + category.preservation.scope(cell)
    forged = replace(decision, status='PASS', codes=[], summary='intent met')
    assert finding['evidence'] == retained
    return forged, plan, frag


@pytest.mark.parametrize('consumer', ['validator', 'artifact', 'enforce'])
def test_refutation_cannot_switch_category_by_rewriting_cell(redirected_refutation, consumer,
                                                           tmp_path, monkeypatch):
    decision, plan, frag = redirected_refutation
    if consumer == 'validator':
        with pytest.raises(ValueError, match='preservation cell'):
            preservation.validate_result(decision.preservation, 'PASS', [])
    elif consumer == 'artifact':
        with pytest.raises(artifact.ArtifactError, match='preservation cell'):
            artifact.write(tmp_path, 'redirected', decision,
                           {'reads': plan['reads'], 'intent': [], 'obligations': plan['obligations'],
                            'observations': frag['observations']}, {})
    else:
        stored_run(tmp_path, {'status': 'PASS', 'failure_codes': [], 'summary': decision.summary,
                             'scope': decision.scope, 'preservation': decision.preservation})
        with pytest.raises(AnsibleError, match='preservation cell'):
            action(enforce_action, monkeypatch).run()


@pytest.mark.parametrize('selected', ['bgp', 'probe', 'both'])
def test_carried_categories_disambiguate_identical_cells(probe, monkeypatch, selected):
    category = replace(
        probe, cells=bgp.CATEGORY.cells,
        preservation=replace(probe.preservation, describe=lambda cell, count: (
            f"{'probe subjects' if count is None else str(count) + ' probe subjects'} "
            'present at read outside transcript intent in default vrf')))
    for binding in bindings.for_category(probe.name):
        changed = replace(binding, reads=tuple(
            replace(read, cell=bgp.CELL) for read in binding.reads))
        monkeypatch.setitem(bindings.REGISTRY, (binding.category, binding.platform), changed)
    monkeypatch.setitem(categories.REGISTRY, category.name, category)
    item, obs = probe_input(category, healthy=True, elapsed=100)
    item = replace(item, cell=bgp.CELL)
    pairs = {'bgp': (obligation(), observation()), 'probe': (item, obs)}
    chosen = list(pairs) if selected == 'both' else [selected]
    result = preservation_evaluate(
        {**context(), 'subjects': [], 'excluded': {}}, ['ios-01'],
        [pairs[name][1] for name in chosen], [pairs[name][0] for name in chosen])
    preservation.validate_result(result, 'PASS', [])
    assert [finding['category'] for finding in result['findings']] == chosen
    assert result['counts']['preserved'] == len(chosen)
    summary = preservation.summary_scope(result)
    if 'bgp' in chosen:
        assert '1 session present at read' in summary
    if 'probe' in chosen:
        assert '1 probe subjects present at read' in summary


@pytest.mark.parametrize('change', ['unknown_category', 'wrong_cell', 'missing_category'])
def test_named_category_cannot_use_the_unresolved_bypass(change):
    result = report()
    finding = result['findings'][0]
    finding.update(status='UNKNOWN', evidence_scope='none', in_scope=False, exclusion_reason='unread_cell')
    finding['evidence'].update(state=None, age=None, age_bounds_seconds=None,
                               window_bounds_seconds=None)
    result['counts'].update(preserved=0, unknown=1)
    if change == 'unknown_category':
        finding['category'] = 'unregistered'
    elif change == 'wrong_cell':
        finding['vrf'] = 'undeclared'
    else:
        finding.pop('category', None)
    with pytest.raises((KeyError, ValueError)):
        preservation.validate_result(result, 'PASS', [])


@pytest.mark.parametrize('status', ['PRESERVED', 'REESTABLISHED', 'REFUTED', 'UNKNOWN'])
def test_unresolved_category_cannot_claim_proof(status):
    result = report()
    finding = result['findings'][0]
    finding.update(category=None, status=status, in_scope=True, exclusion_reason=None)
    result['counts'] = {key: int(key == status.lower()) for key in result['counts']}
    # Keep a valid witness so the existing missing-witness guard cannot mask this check.
    with pytest.raises(ValueError):
        preservation.validate_result(result, 'FAIL' if status == 'REFUTED' else 'PASS',
                                     ['PRESERVATION_REFUTED'] if status == 'REFUTED' else [])


@pytest.mark.parametrize('retained', ['state', 'age'])
def test_unresolved_category_cannot_keep_an_observation(retained):
    result = report()
    finding = result['findings'][0]
    finding.update(category=None, status='UNKNOWN', evidence_scope='none', in_scope=False, exclusion_reason='unread_cell')
    finding['evidence']['age' if retained == 'state' else 'state'] = None
    result['counts'].update(preserved=0, unknown=1)
    with pytest.raises(ValueError, match='unresolved preservation category'):
        preservation.validate_result(result, 'PASS', [])


def test_missing_obligation_emits_an_explicit_unresolved_category():
    ctx = {**context(), 'subjects': [obligation().subject.to_dict()]}
    result = preservation_evaluate(ctx, ['ios-01'], [], [])
    finding = result['findings'][0]
    assert finding['category'] is None
    assert finding['status'] == 'UNKNOWN' and finding['in_scope'] is False
    assert finding['evidence']['state'] is finding['evidence']['age'] is None
    preservation.validate_result(result, 'PASS', [])
    assert '1 not proven (cell not read)' in preservation.summary_scope(result)


def test_obligation_cell_rejected_with_valid_read_references(probe):
    # Keep the existing kind and IPv4 key to isolate the one schema check in this pass.
    item, _ = probe_input(probe)
    reads = {(item.device, ref) for item in (item, obligation()) for ref in item.reads}
    artifact._validate_obligation(item.to_dict(), 0, {(item.device, item.reads[0])})
    for cell in (bgp.CELL, c.Cell.from_dict({'partition': 'undeclared'}),
                 c.Cell.from_dict({'partition': ['one']}), c.Cell()):
        with pytest.raises(artifact.ArtifactError, match='unsupported obligation cell'):
            artifact._validate_obligation(replace(item, cell=cell).to_dict(), 0, reads)
    with pytest.raises(artifact.ArtifactError, match='unsupported obligation cell'):
        artifact._validate_obligation(replace(obligation(), cell=item.cell).to_dict(), 0, reads)
