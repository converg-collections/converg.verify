"""Regression cases for operational VRF evidence and written intent coverage."""
import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
from ansible_collections.converg.verify.plugins.plugin_utils import engine, planning
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import ios_vrf
from ansible_collections.converg.verify.plugins.plugin_utils.categories import vrf
from test_seal_logic import HOSTVARS
from test_vrf_categories import (  # noqa: F401
    NEW,
    OLD,
    af_args,
    captures,
    clean_spool,
    global_args,
    run_actions,
    task,
)

EFFECTIVE = ("effective route targets, including VRF-level targets the family inherits; "
             "the family's own route targets and configuration are read from the VRF definition")
DELETING = (OLD / 'LI7del__ios__006__LI7del-r001-1-show-vrf-detail.txt').read_text()
GONE = (OLD / 'LI7del__ios__064__LI7del-r030-1-show-vrf-detail.txt').read_text()
INHERITED = (OLD / 'LI6__ios__002__LI6-00-show-vrf-detail-cv-a.txt').read_text()


def run(monkeypatch, tmp_path, module, args, detail, preservation=False):
    raw = captures('ios')
    raw['show vrf detail'] = detail
    return run_actions(monkeypatch, tmp_path, task('ios', module, args), raw, preservation=preservation)


def plan(vendor, module, args):
    return planning.build_plan([task(vendor, module, args)], HOSTVARS)


@pytest.mark.parametrize('module', ['vrf_global', 'vrf_address_family'])
@pytest.mark.parametrize('detail', [DELETING, GONE], ids=['deleting', 'gone'])
def test_deleting_subject_never_passes(monkeypatch, tmp_path, module, detail):
    args = global_args('ios', 'CV_B', rd='65001:102') if module == 'vrf_global' else af_args()
    if module == 'vrf_address_family':
        args['config'][0]['name'] = 'CV_B'
    _, _, result, _ = run(monkeypatch, tmp_path, module, args, detail)
    assert result.status == 'FAIL' and 'STATE_MISMATCH' in result.codes
    if detail == DELETING:
        assert 'being deleted' in str(result)


@pytest.mark.parametrize('category,kind,expected', [
    ('vrf', 'vrf.present', {'present': True, 'rd': '65001:102'}),
    ('vrf', 'vrf.rd_unset', {'rd': None}),
    ('vrf_af', 'vrf_af.active', {'active': True}),
    ('vrf_af', 'vrf_af.route_targets', {'rt_export': [], 'comparison': 'contains'}),
    ('vrf_af', 'vrf_af.maps', {'import_map': None}),
])
def test_every_row_on_a_deleting_subject_refutes(category, kind, expected):
    from ansible_collections.converg.verify.plugins.plugin_utils.records import Obligation
    cell = vrf.EMPTY if category == 'vrf' else vrf.AF_CELLS[0]
    cat = vrf.CATEGORIES[category]
    values = ios_vrf.parse_table_evidence(DELETING).value
    fact = cat.decode('ios-01', {'vrf.table': values}, cell, unreadable={}).get(c.SubjectKey('ios-01', cell, 'CV_B'))
    item = Obligation('review', 'ios-01', kind, 'CV_B', expected, category=category, cell=cell)
    for row in cat.rows(item):
        assert engine.evaluate_row(row, fact).status is c.RowStatus.REFUTED
        assert 'being deleted' in row.detail


@pytest.mark.xfail(strict=True, raises=AssertionError, reason='Needs shared contract support: endpoint preservation refutation and replay')
def test_deleting_survivor_refutes_preservation(monkeypatch, tmp_path):
    _, _, result, _ = run(monkeypatch, tmp_path, 'vrf_global', global_args('ios'), DELETING, True)
    findings = [f for f in result.preservation['findings'] if f['category'] == 'vrf' and f['peer'] == 'CV_B']
    assert findings and all(f['status'] == 'REFUTED' for f in findings), result.preservation
    assert all('being deleted' in f['detail'] for f in findings)


@pytest.mark.parametrize('with_targets', [False, True])
def test_replaced_targets_use_configuration_reader(monkeypatch, tmp_path, with_targets):
    args = af_args(**({'route_target': {'exports': [{'rt_value': '65000:1'}]}} if with_targets else {}))
    args['state'] = 'replaced'
    args['config'][0]['address_families'][0]['afi'] = 'ipv6'
    p, _, result, _ = run(monkeypatch, tmp_path, 'vrf_address_family', args, INHERITED)
    assert not any(o.kind == 'vrf_af.route_targets' for o in p.obligations)
    assert result.status == ('FAIL' if with_targets else 'PASS'), result.summary
    assert any(o.kind == 'vrf_af.configured' for o in p.obligations) is with_targets
    leaves = [i for i in p.coverage if '.route_target.' in (i['path'] or '')]
    assert all(i['disposition'] == 'verified' for i in leaves)
    assert 'replaced' not in ios_vrf.AF_ADAPTER.state_reasons


@pytest.mark.xfail(strict=True, raises=AssertionError, reason='Needs shared contract support: fixed proven row detail')
def test_merged_inherited_targets_describe_effective_scope(monkeypatch, tmp_path):
    args = af_args(route_target={'exports': [{'rt_value': '65000:1'}]})
    args['config'][0]['address_families'][0]['afi'] = 'ipv6'
    _, _, result, _ = run(monkeypatch, tmp_path, 'vrf_address_family', args, INHERITED)
    assert result.status == 'PASS'
    findings = [f for f in result.findings if EFFECTIVE in f.detail]
    assert findings and all(f.status == 'met' for f in findings)
    assert EFFECTIVE in result.summary


@pytest.mark.parametrize('format_word,status', [('Old CLI format, supports IPv4 only', 'REFUTED'), ('', 'UNKNOWN')])
def test_definition_requires_printed_new_cli_format(monkeypatch, tmp_path, format_word, status):
    detail = (NEW / 'vr1-a_0.txt').read_text().replace('New CLI format, supports multiple address-families', format_word)
    p, fragment, result, _ = run(monkeypatch, tmp_path, 'vrf_global', global_args('ios'), detail)
    assert result.status == 'FAIL'
    assert ('STATE_MISMATCH' if status == 'REFUTED' else 'EVIDENCE_UNAVAILABLE') in result.codes
    value = next(r['value'] for o in fragment['observations'] for r in o['rounds'] if 'vrfs' in r['value'])
    assert value['vrfs']['CV_A']['cli_format'] == ('old' if format_word else None)
    if format_word:
        assert 'vrf definition' in str(result) and 'ip vrf' in str(result)
    assert p.obligations


def test_unprinted_family_is_unknown(monkeypatch, tmp_path):
    detail = (NEW / 'vr1-a_0.txt').read_text().replace('Address family ipv6 unicast not active\n', '')
    args = af_args()
    args['config'][0]['address_families'][0]['afi'] = 'ipv6'
    _, _, result, _ = run(monkeypatch, tmp_path, 'vrf_address_family', args, detail)
    assert result.status == 'FAIL' and 'EVIDENCE_UNAVAILABLE' in result.codes
    assert 'cell_not_readable' in str(result) and 'absent from vrf.table' not in str(result)


def test_plain_import_does_not_match_family_form(monkeypatch, tmp_path):
    _, _, result, _ = run(monkeypatch, tmp_path, 'vrf_address_family',
                         af_args(import_config={'map': 'CV_MAP2'}), (NEW / 'vr1-b_0.txt').read_text())
    assert result.status == 'FAIL' and 'STATE_MISMATCH' in result.codes
    assert 'import_form' in str(result)


def test_no_families_is_unclaimed():
    args = af_args()
    args['config'].append({'name': 'CV_B'})
    p = plan('ios', 'vrf_address_family', args)
    leaf = next(i for i in p.coverage if i['path'] == 'config[1].name')
    assert leaf['disposition'] == 'unclaimed' and leaf['reason'] == 'no_admission_for_leaf'
    assert not any(o.peer == 'CV_B' for o in p.obligations)


@pytest.mark.parametrize('vendor', ['ios', 'eos'])
def test_legacy_default_definition_is_unclaimed(vendor):
    p = plan(vendor, 'vrf', {'name': 'default', 'rd': '65001:1', 'interfaces': ['Loopback101'], 'state': 'present'})
    for path in ('name', 'rd'):
        leaf = next(i for i in p.coverage if i['path'] == path)
        assert leaf['disposition'] == 'unclaimed' and leaf['reason'] == 'no_admission_for_leaf'
    assert any(o.category == 'vrf_interface' for o in p.obligations)


@pytest.mark.parametrize('vendor', ['ios', 'eos'])
def test_legacy_members_are_inside_intent(monkeypatch, tmp_path, vendor):
    args = {'name': 'CV_A', 'interfaces': ['Loopback101'], 'state': 'present'}
    p, _, result, _ = run_actions(monkeypatch, tmp_path, task(vendor, 'vrf', args), captures(vendor), preservation=True)
    assert any(o.peer == 'Loopback101' for o in p.obligations)
    assert not any(f['peer'] == 'Loopback101' for f in result.preservation['findings'])


def test_legacy_interfaces_purge_is_unclaimed():
    p = plan('ios', 'vrf', {'name': 'CV_A', 'interfaces': ['Loopback101'], 'state': 'present'})
    assert any(o.category == 'vrf_interface' for o in p.obligations)
    leaf = next(i for i in p.coverage if i['path'] == 'interfaces[0]')
    assert leaf['disposition'] == 'unclaimed' and leaf['reason'] == 'no_reader_for_mode'
    assert 'absence' in ios_vrf.LEGACY_ADAPTER.state_reasons['present']


@pytest.mark.parametrize('top_name,enabled,expected', [(None, False, 0), ('CV_A', False, 0), ('CV_B', True, 0), ('CV_A', True, 1)])
def test_ios_associated_interfaces_respect_vendor_gate(top_name, enabled, expected):
    args = {'vrfs': [{'name': 'CV_A', 'associated_interfaces': ['Loopback101']}], 'state': 'present'}
    if top_name:
        args['name'] = top_name
    if enabled:
        args['associated_interfaces'] = ['Loopback102']
    p = plan('ios', 'vrf', args)
    members = [o for o in p.obligations if o.kind == 'vrf_interface.member']
    assert len(members) == expected
    assert len([o for o in p.obligations if o.kind == 'vrf_interface.routed']) == expected
    leaf = next(i for i in p.coverage if i['path'] == 'vrfs[0].associated_interfaces[0]')
    assert leaf['disposition'] == ('verified' if expected else 'unclaimed')
    if not expected:
        assert leaf['reason'] == 'no_admission_for_leaf'


def test_exact_target_row_does_not_accept_extra_values():
    from dataclasses import replace
    p = plan('ios', 'vrf_address_family', af_args(route_target={'exports': [{'rt_value': '65001:101'}]}))
    item = next(o for o in p.obligations if o.kind == 'vrf_af.route_targets')
    item = replace(item, expected={**item.expected, 'rt_export': []})
    value = ios_vrf.parse_table_evidence((OLD / 'LI4__ios__004__LI4-a-02-show-vrf-detail.txt').read_text()).value
    fact = vrf.AF_CATEGORY.decode('ios-01', {'vrf.table': value}, item.cell, unreadable={}).get(item.subject)
    exact = replace(item, expected={**item.expected, 'comparison': 'exact'})
    assert all(engine.evaluate_row(r, fact).status is c.RowStatus.REFUTED for r in vrf.rows_for(exact))
    assert all(engine.evaluate_row(r, fact).status is c.RowStatus.PROVEN for r in vrf.rows_for(item))


@pytest.mark.parametrize('vendor,collection', [('ios', 'vrfs'), ('eos', 'aggregate')])
def test_default_aggregate_does_not_claim_inherited_rd(vendor, collection):
    p = plan(vendor, 'vrf', {collection: [{'name': 'default'}], 'rd': '65001:1',
                              'interfaces': ['Loopback101'], 'state': 'present'})
    leaf = next(i for i in p.coverage if i['path'] == 'rd')
    assert leaf['disposition'] == 'unclaimed' and leaf['reason'] == 'no_admission_for_leaf'
    assert not any(o.category == 'vrf' for o in p.obligations)


@pytest.mark.xfail(strict=True, raises=AssertionError, reason='Needs shared contract support: refutation before field unreadability')
def test_deletion_refutes_even_when_the_row_field_is_unreadable():
    from dataclasses import replace
    p = plan('ios', 'vrf_address_family', af_args())
    item = replace(p.obligations[0], peer='CV_B')
    value = ios_vrf.parse_table_evidence(DELETING).value
    fact = vrf.AF_CATEGORY.decode('ios-01', {'vrf.table': value}, item.cell, unreadable={}).get(item.subject)
    fact = replace(fact, unreadable=frozenset({'active'}), unreadable_reasons={'active': 'cell_not_readable'})
    assert all(engine.evaluate_row(row, fact).status is c.RowStatus.REFUTED for row in vrf.rows_for(item))
