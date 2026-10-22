# SPDX-License-Identifier: GPL-3.0-or-later
"""Configuration claims through the declared reads and sealed evidence."""
import json
from dataclasses import replace
from types import SimpleNamespace

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import artifact, planning
from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import eos_vrf, ios_vrf
from ansible_collections.converg.verify.plugins.plugin_utils.bindings.acl_fields import (
    remark_digest,
)
from ansible_collections.converg.verify.plugins.plugin_utils.categories import vrf
from test_seal_logic import HOSTVARS
from test_vrf_categories import (  # noqa: F401
    af_args,
    captures,
    clean_spool,
    global_args,
    run_actions,
    task,
)
from test_vrf_config import COMMAND, EOS, IOS, LE2, LE2_TABLE, LI5, LI6, LI8_0, LI8_0_TABLE, text


def configured_run(monkeypatch, tmp_path, vendor, module, args, config):
    raw = captures(vendor)
    platform = IOS if vendor == 'ios' else EOS
    raw[COMMAND[platform]] = config
    raw['show vrf detail' if vendor == 'ios' else 'show vrf | json'] = text(LI8_0_TABLE if vendor == 'ios' else LE2_TABLE)
    return run_actions(monkeypatch, tmp_path, task(vendor, module, args), raw)


@pytest.mark.parametrize('capture,status', [(LI6, 'PASS'), (LI5, 'FAIL')])
def test_global_configured_target(monkeypatch, tmp_path, capture, status):
    args = global_args('ios', route_target={'exports': ['65000:1']})
    p, fragment, result, published = configured_run(monkeypatch, tmp_path, 'ios', 'vrf_global', args, text(capture))
    assert result.status == status, result.summary
    assert any(o.kind == 'vrf.configured' and o.to_dict()['expected']['configured_rt_export'] == ['65000:1'] for o in p.obligations)
    assert any(r.read_id == 'vrf.config' for r in p.reads)
    assert result.status == 'PASS' or 'STATE_MISMATCH' in result.codes
    assert fragment and published


@pytest.mark.parametrize('changed', [False, True])
def test_eos_description_is_only_a_digest(monkeypatch, tmp_path, changed):
    raw = text(LE2)
    description = next(line.strip().removeprefix('description ') for line in raw.splitlines() if line.strip().startswith('description '))
    if changed:
        raw = raw.replace(description, 'another description')
    args = global_args('eos', description=description)
    p, fragment, result, published = configured_run(monkeypatch, tmp_path, 'eos', 'vrf_global', args, raw)
    assert result.status == ('FAIL' if changed else 'PASS'), result.summary
    item = next(o for o in p.obligations if o.kind == 'vrf.configured')
    assert item.expected['description_digest'] == remark_digest(description)
    surfaces = [json.dumps(p.to_dict()), json.dumps(fragment), result.summary, str(result), str(published)]
    surfaces += [path.read_text(errors='replace') for path in tmp_path.rglob('*') if path.is_file()]
    assert all(description not in surface and 'another description' not in surface for surface in surfaces)
    if changed:
        assert 'STATE_MISMATCH' in result.codes and 'sha256:' in str(result)


@pytest.mark.parametrize('capture,bad_field', [(LI6, 'configured_rt_import'), (LI8_0, 'configured_rt_export')])
def test_replaced_targets_are_exact(monkeypatch, tmp_path, capture, bad_field):
    args = af_args(route_target={'exports': [{'rt_value': '65001:101'}]})
    args['state'] = 'replaced'
    p, _, result, _ = configured_run(monkeypatch, tmp_path, 'ios', 'vrf_address_family', args, text(capture))
    items = [o for o in p.obligations if o.kind == 'vrf_af.configured']
    assert len(items) == 1
    assert items[0].to_dict()['expected'] == {'configured_rt_export': ['65001:101'], 'configured_rt_import': [], 'comparison': 'exact'}
    assert result.status == 'FAIL' and 'STATE_MISMATCH' in result.codes, result.summary
    assert any(f.status == 'failed' and bad_field in f.detail for f in result.findings)
    assert not any(o.kind == 'vrf_af.route_targets' for o in p.obligations)


@pytest.mark.parametrize('targets', [None, {}])
def test_replaced_without_targets_claims_no_targets(monkeypatch, tmp_path, targets):
    args = af_args(**({} if targets is None else {'route_target': targets}))
    args['state'] = 'replaced'
    p, _, result, _ = configured_run(monkeypatch, tmp_path, 'ios', 'vrf_address_family', args, text(LI8_0))
    assert {o.kind for o in p.obligations} == {'vrf_af.active'}
    assert not any(r.read_id == 'vrf.config' for r in p.reads)
    assert result.status == 'PASS', result.summary


def test_merged_targets_only_use_effective_table():
    p = planning.build_plan([task('ios', 'vrf_address_family', af_args(route_target={'exports': [{'rt_value': '65001:101'}]}))], HOSTVARS)
    assert not p.problems
    assert {o.kind for o in p.obligations} == {'vrf_af.active', 'vrf_af.route_targets'}
    item = next(o for o in p.obligations if o.kind == 'vrf_af.route_targets')
    assert item.to_dict()['expected'] == {'rt_export': ['65001:101'], 'comparison': 'contains'}
    assert not any(r.read_id == 'vrf.config' for r in p.reads)


@pytest.mark.parametrize('family', [False, True])
def test_missing_block_is_terminal_unknown(monkeypatch, tmp_path, family):
    args = af_args(route_target={'exports': [{'rt_value': '65001:101'}]}) if family else global_args('ios', route_target={'exports': ['65000:1']})
    if family:
        args['state'] = 'replaced'
    raw = 'vrf definition CV_A\n rd 65001:101\n' if family else ''
    p, fragment, result, _ = configured_run(monkeypatch, tmp_path, 'ios', 'vrf_address_family' if family else 'vrf_global', args, raw)
    assert result.status == 'FAIL' and 'EVIDENCE_UNAVAILABLE' in result.codes, result.summary
    assert 'no VRF definition block was printed' in str(result)
    assert all(len(item['rounds']) == 1 for item in fragment['observations'])
    assert p.obligations


def test_configuration_rows_safe_and_unsafe_row_refused():
    p = planning.build_plan([task('ios', 'vrf_global', global_args('ios', route_target={'exports': ['65000:1']}))], HOSTVARS)
    assert not p.problems
    item = next(o for o in p.obligations if o.kind == 'vrf.configured')
    for row in item.rows:
        assert row.human_read == f'vrf.config / {row.field}'
        assert row.missing_detail == 'CV_A is absent from vrf.table'
        artifact._safe_message(row.human_read, 'human_read')
        artifact._safe_message(row.detail, 'detail')
    row = replace(item.rows[0], human_read='show running-config')
    bad = replace(item, rows=(row,))
    with pytest.raises(artifact.ArtifactError):
        artifact._validate_obligation(bad.to_dict(), 0, {(r.device, r.read) for r in p.reads})


@pytest.mark.parametrize('category,names,cell', [
    ('vrf', vrf.VRF_CONFIG_NAMES, vrf.EMPTY),
    ('vrf_af', vrf.AF_CONFIG_NAMES, vrf.AF_CELLS[0]),
])
def test_all_candidate_configuration_row_text_is_safe(category, names, cell):
    attributes = {item.name: item for item in vrf.CATEGORIES[category].attributes}
    fields = names & attributes.keys()
    assert fields
    for name in sorted(fields):
        candidates = (None, False, 0, 1, 'CV_MAP', 'Loopback1', '1.1.1.1', [])
        value = next(value for value in candidates if attributes[name].domain(value))
        expected = {name: value}
        if name in vrf.CONFIG_SETS:
            expected['comparison'] = 'exact'
        item = SimpleNamespace(category=category, kind=category + '.configured', peer='CV_A', expected=expected,
                               subject=c.SubjectKey('ios-01', cell, 'CV_A'))
        for row in vrf.rows_for(item):
            for field in ('human_read', 'detail', 'missing_detail'):
                artifact._safe_message(getattr(row, field), name + '.' + field)


def test_config_only_part_does_not_poison_operational_fields():
    table = ios_vrf.parse_table_evidence(text(LI8_0_TABLE)).value
    parsed = ios_vrf.parse_config_evidence('vrf definition CV_A\n future-option invalid\n')
    facts = vrf.decode_vrf('ios-01', {'vrf.table': table, 'vrf.config': parsed.value}, vrf.EMPTY,
                           unreadable={'vrf.config': parsed.unreadable})
    fact = facts.get(c.SubjectKey('ios-01', vrf.EMPTY, 'CV_A'))
    assert 'present' not in fact.unreadable and 'rd' not in fact.unreadable
    assert 'configured_rt_export' in fact.unreadable
    assert 'configured_rt_export' in fact.terminal


def test_config_subject_without_table_is_refused():
    with pytest.raises(ValueError, match='VRF configuration has no operational subject'):
        vrf.decode_vrf('ios-01', {'vrf.table': {'vrfs': {}, 'address_families': {}},
                                'vrf.config': ios_vrf.parse_config_evidence('vrf definition CV_A\n')}, vrf.EMPTY, unreadable={})


def test_template_certification_controls_claims(monkeypatch):
    args = global_args('ios', vnet={'tag': 42})
    record = task('ios', 'vrf_global', args)
    p = planning.build_plan([record], HOSTVARS)
    leaf = next(i for i in p.coverage if i['path'] and i['path'].endswith('.vnet.tag'))
    assert leaf['reason'] == 'uncertified_read' and leaf['disposition'] == 'unclaimed'
    assert not any(o.kind == 'vrf.configured' for o in p.obligations)
    monkeypatch.setattr(ios_vrf, 'CERTIFIED_FORMS', ios_vrf.CERTIFIED_FORMS | {'vrf.vnet_tag'})
    p = planning.build_plan([task('ios', 'vrf_global', args)], HOSTVARS)
    assert not p.problems
    assert next(o for o in p.obligations if o.kind == 'vrf.configured').expected['vnet_tag'] == 42
    assert next(i for i in p.coverage if i['path'] and i['path'].endswith('.vnet.tag'))['disposition'] == 'verified'


def test_eos_description_default():
    args = global_args('eos')
    args['state'] = 'replaced'
    p = planning.build_plan([task('eos', 'vrf_global', args)], HOSTVARS)
    assert not p.problems
    assert next(o for o in p.obligations if o.kind == 'vrf.configured').expected == {'description_digest': None}
    assert 'replaced' not in ios_vrf.AF_ADAPTER.state_reasons
    assert not hasattr(ios_vrf.AF_ADAPTER, 'unclaimed_read')
    assert eos_vrf.CERTIFIED_FORMS == {'vrf.description_digest'}


def test_target_replacement_retires_earlier_merged_values():
    first = task('ios', 'vrf_address_family', af_args(route_target={'exports': [{'rt_value': '65001:111'}]}))
    args = af_args(route_target={'exports': [{'rt_value': '65001:101'}]})
    args['state'] = 'replaced'
    second = {**task('ios', 'vrf_address_family', args), 'sequence': 2}
    p = planning.build_plan([first, second], HOSTVARS)
    assert not p.problems
    assert not any(o.kind == 'vrf_af.route_targets' for o in p.obligations)
    assert next(o for o in p.obligations if o.kind == 'vrf_af.configured').to_dict()['expected'] == {
        'configured_rt_export': ['65001:101'], 'configured_rt_import': [], 'comparison': 'exact'}


def test_certified_structured_leaf_can_seal_without_a_core_change(monkeypatch, tmp_path):
    name = 'mdt_auto_discovery_ingress_replication_inter_as_mdt_hello_enable'
    monkeypatch.setattr(ios_vrf, 'CERTIFIED_FORMS', ios_vrf.CERTIFIED_FORMS | {'vrf_af.' + name})
    args = af_args(mdt={'auto_discovery': {'ingress_replication': {'inter_as': {'mdt_hello_enable': True}}}})
    raw = 'vrf definition CV_A\n address-family ipv4\n  mdt auto-discovery ingress-replication inter-as mdt-hello-enable\n exit-address-family\n'
    p, _, result, _ = configured_run(monkeypatch, tmp_path, 'ios', 'vrf_address_family', args, raw)
    assert result.status == 'PASS', result.summary
    item = next(o for o in p.obligations if o.kind == 'vrf_af.configured')
    assert item.to_dict()['expected'] == {name: True}
    for row in item.rows:
        artifact._safe_message(row.human_read, 'human_read')
        artifact._safe_message(row.detail, 'detail')


def test_modern_targets_displace_ignored_deprecated_arguments():
    args = af_args(route_target={'export': '65001:201', 'exports': [{'rt_value': '65001:101'}]})
    p = planning.build_plan([task('ios', 'vrf_address_family', args)], HOSTVARS)
    assert not p.problems
    item = next(o for o in p.obligations if o.kind == 'vrf_af.route_targets')
    assert item.to_dict()['expected'] == {'rt_export': ['65001:101'], 'comparison': 'contains'}
    leaf = next(i for i in p.coverage if i['path'] and i['path'].endswith('route_target.export'))
    assert leaf['reason'] == 'no_admission_for_leaf'


def test_replaced_empty_direction_clears_both_directions():
    args = af_args(route_target={'exports': []})
    args['state'] = 'replaced'
    p = planning.build_plan([task('ios', 'vrf_address_family', args)], HOSTVARS)
    assert not p.problems
    assert next(o for o in p.obligations if o.kind == 'vrf_af.configured').to_dict()['expected'] == {
        'configured_rt_export': [], 'configured_rt_import': [], 'comparison': 'exact'}


@pytest.mark.parametrize('first_replaced', [False, True])
def test_later_task_preserves_the_target_comparison(first_replaced):
    first_args = af_args(route_target={'exports': [{'rt_value': '65001:101'}]})
    first_args['state'] = 'replaced' if first_replaced else 'merged'
    second_args = af_args(**({'route_target': {'exports': [{'rt_value': '65001:111'}]}} if first_replaced else {}))
    second_args['state'] = 'merged' if first_replaced else 'replaced'
    records = [task('ios', 'vrf_address_family', first_args),
               {**task('ios', 'vrf_address_family', second_args), 'sequence': 2}]
    p = planning.build_plan(records, HOSTVARS)
    assert not p.problems
    item = next(o for o in p.obligations if 'comparison' in o.expected)
    if first_replaced:
        assert item.kind == 'vrf_af.configured'
        assert item.to_dict()['expected'] == {'configured_rt_export': ['65001:101', '65001:111'],
                                 'configured_rt_import': [], 'comparison': 'exact'}
    else:
        assert item.kind == 'vrf_af.route_targets'
        assert item.to_dict()['expected'] == {'rt_export': ['65001:101'], 'comparison': 'contains'}


def test_eos_admissions_match_its_definition_grammar():
    assert {item.attribute for item in eos_vrf.BINDING.admissions} == {'present', 'rd', 'description_digest'}


@pytest.mark.parametrize('with_description', [False, True])
def test_eos_replaced_description_default_is_observed(monkeypatch, tmp_path, with_description):
    args = global_args('eos')
    args['state'] = 'replaced'
    raw = text(LE2) if with_description else 'vrf instance CV_A\n'
    _, _, result, _ = configured_run(monkeypatch, tmp_path, 'eos', 'vrf_global', args, raw)
    assert result.status == ('FAIL' if with_description else 'PASS'), result.summary
    if with_description:
        assert 'STATE_MISMATCH' in result.codes


@pytest.mark.parametrize('with_description', [False, True])
def test_global_replaced_unnamed_export_is_empty(monkeypatch, tmp_path, with_description):
    args = global_args('ios', rd='65001:101')
    args['state'] = 'replaced'
    raw = text(LI5)
    if not with_description:
        # Synthetic post-replacement text: the module also clears the description.
        raw = '\n'.join(line for line in raw.splitlines() if not line.strip().startswith('description ')) + '\n'
    p, _, result, _ = configured_run(monkeypatch, tmp_path, 'ios', 'vrf_global', args, raw)
    item = next(o for o in p.obligations if o.kind == 'vrf.configured')
    assert item.to_dict()['expected'] == {'description_digest': None, 'configured_rt_export': [], 'comparison': 'exact'}
    assert result.status == ('FAIL' if with_description else 'PASS'), result.summary
    if with_description:
        assert 'STATE_MISMATCH' in result.codes


def test_eos_parts_only_name_its_category_fields():
    parsed = eos_vrf.parse_config_evidence('vrf instance CV_A\n   future-option ignored\n')
    assert len(parsed.unreadable) == 1
    assert parsed.unreadable[0].fields == vrf.VRF_CONFIG_NAMES


def test_future_stitching_certification_keeps_replacement_defaults(monkeypatch):
    forms = {'vrf_af.configured_rt_export_stitching', 'vrf_af.configured_rt_import_stitching'}
    monkeypatch.setattr(ios_vrf, 'CERTIFIED_FORMS', ios_vrf.CERTIFIED_FORMS | forms)
    args = af_args(route_target={'exports': [{'rt_value': '65001:101'}]})
    args['state'] = 'replaced'
    p = planning.build_plan([task('ios', 'vrf_address_family', args)], HOSTVARS)
    assert not p.problems
    item = next(o for o in p.obligations if o.kind == 'vrf_af.configured')
    assert item.to_dict()['expected'] == {'configured_rt_export': ['65001:101'], 'configured_rt_import': [],
                             'configured_rt_export_stitching': [], 'configured_rt_import_stitching': [],
                             'comparison': 'exact'}


def test_ios_replaced_retires_earlier_description():
    first = task('ios', 'vrf_global', global_args('ios', description='earlier description'))
    args = global_args('ios', rd='65001:101')
    args['state'] = 'replaced'
    second = {**task('ios', 'vrf_global', args), 'sequence': 2}
    p = planning.build_plan([first, second], HOSTVARS)
    assert not p.problems
    item = next(o for o in p.obligations if o.kind == 'vrf.configured')
    assert item.expected['description_digest'] is None


def test_replaced_retires_earlier_plain_maps_with_named_default_gaps():
    first = task('ios', 'vrf_address_family', af_args(import_config={'map': 'OLD_IN'}, export={'map': 'OLD_OUT'}))
    args = af_args()
    args['state'] = 'replaced'
    second = {**task('ios', 'vrf_address_family', args), 'sequence': 2}
    p = planning.build_plan([first, second], HOSTVARS)
    assert not p.problems
    assert {o.kind for o in p.obligations} == {'vrf_af.active'}
    gaps = {row['path'] for row in p.coverage if row['reason'] == 'no_platform_default'}
    assert {'import_map', 'export_map', 'import_form'} <= gaps


@pytest.mark.parametrize('module,args,field', [
    ('vrf_global', global_args('ios', vpn={'id': '1:1'}), 'vpn_id'),
    ('vrf', {'name': 'CV_A', 'description': 'earlier description', 'state': 'present'}, 'description'),
])
def test_global_replaced_retires_earlier_operational_slots(module, args, field):
    first = task('ios', module, args)
    replacement = global_args('ios')
    replacement['state'] = 'replaced'
    second = {**task('ios', 'vrf_global', replacement), 'sequence': 2}
    p = planning.build_plan([first, second], HOSTVARS)
    assert not p.problems
    present = next(item for item in p.obligations if item.kind == 'vrf.present')
    assert field not in present.expected
    assert any(row['path'] == field and row['reason'] == 'no_platform_default' for row in p.coverage)


@pytest.mark.parametrize('module,args,field,category', [
    ('vrf_global', global_args('ios', vnet={'tag': 100}), 'vnet_tag', 'vrf'),
    ('vrf_address_family', af_args(mdt={'mode': {'gre': True}}), 'mdt_mode_gre', 'vrf_af'),
])
def test_future_certified_scalars_retire_on_replacement(monkeypatch, module, args, field, category):
    monkeypatch.setattr(ios_vrf, 'CERTIFIED_FORMS', ios_vrf.CERTIFIED_FORMS | {category + '.' + field})
    first = task('ios', module, args)
    replacement = global_args('ios') if module == 'vrf_global' else af_args()
    replacement['state'] = 'replaced'
    second = {**task('ios', module, replacement), 'sequence': 2}
    p = planning.build_plan([first, second], HOSTVARS)
    assert not p.problems
    assert all(field not in item.expected for item in p.obligations)
    assert any(row['path'] == field and row['reason'] == 'no_platform_default' for row in p.coverage)
