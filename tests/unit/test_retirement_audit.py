# SPDX-License-Identifier: GPL-3.0-or-later
"""A rewrite may retire intent only when the derived claims cover the removal."""
from dataclasses import replace

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import (
    adapters,
    bindings,
    engine,
    intent,
    obligations,
    planning,
    spool,
)
from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp
from ansible_collections.converg.verify.plugins.plugin_utils.records import Obligation
from test_bgp_replaced import CVAF, EOS, GLOBAL, HOSTVARS, IOS, global_task, peer

X, Y = '10.100.0.2', '10.100.0.9'


@pytest.fixture(autouse=True)
def block_adapters(monkeypatch):
    # SYNTHETIC adapter declaration: exercise the core grant before the global
    # bindings opt into block rewrites. Production adapters have separate path tests.
    for platform in (IOS, EOS):
        adapter = adapters.for_action(GLOBAL[platform])

        def expressions(device, fields, binding, produce=adapter.to_assertions, platform=platform):
            block = (('vrf',) if platform == IOS else ()) if fields['state'] == 'replaced' else None
            return [replace(item, block=block) for item in produce(device, fields, binding)]

        monkeypatch.setattr(adapter, 'to_assertions', expressions)
    spool.close_run()
    spool.clear_capture_failure()
    yield
    spool.close_run()
    spool.clear_capture_failure()


def tasks(platform):
    return [global_task(platform, '65001', [peer(X, 65002), peer(Y, 65009)], state='merged'),
            global_task(platform, '65001', [peer(X, 65002)], sequence=2)]


def compile_audit(records):
    audit = []
    items = intent.compile_intent([planning.captured_task(record) for record in records], retirement_audit=audit)
    return items, audit


def validate_audit(audit, items, derived):
    return engine.validate_retirements(audit, items, derived, bindings.REGISTRY)


def seal(tmp_path, records):
    run = spool.open_run(base_dir=tmp_path)
    for record in records:
        spool.append_task(run, record)
    plan, count = planning.seal_capture(run, HOSTVARS, preservation_enabled=False)
    assert count == len(records)
    return plan, spool.read_document(run, 'plan')


@pytest.mark.parametrize('platform', [IOS, EOS], ids=['ios', 'eos'])
def test_retirement_inside_a_covered_block_seals(tmp_path, platform):
    records = tasks(platform)
    items, audit = compile_audit(records)
    rewrite, = audit
    assert rewrite.sequence == 2 and rewrite.device == records[1]['host']
    assert rewrite.platform == platform and rewrite.category == 'bgp'
    assert rewrite.blocks == ((bgp.CELL, ('vrf',) if platform == IOS else ()),)
    assert rewrite.reached_cells == (bgp.CELL,)
    assert rewrite.retired == (c.SubjectKey(rewrite.device, bgp.CELL, Y),)
    assert all(item.peer != Y for item in items)
    derived = obligations.derive(items)
    assert any(item.kind == bgp.NEIGHBOR_UNNAMED_ABSENT and Y not in item.expected['named'] for item in derived)
    assert validate_audit(audit, items, derived) is None
    plan, stored = seal(tmp_path, records)
    assert plan.problems == [] and stored['problems'] == []


@pytest.mark.parametrize('platform', [IOS, EOS], ids=['ios', 'eos'])
def test_seal_rejects_retirement_when_derivation_omits_its_cover(monkeypatch, tmp_path, platform):
    derive = planning.obligations_module.derive

    def omit_absence(items):
        return [item for item in derive(items) if item.kind != bgp.NEIGHBOR_UNNAMED_ABSENT]

    monkeypatch.setattr(planning.obligations_module, 'derive', omit_absence)
    plan, stored = seal(tmp_path, tasks(platform))
    assert [code for code, _ in plan.problems] == ['INTEGRITY_FAILED']
    assert stored['problems'][0]['code'] == 'INTEGRITY_FAILED'
    message = plan.problems[0][1]
    assert tasks(platform)[1]['host'] in message and 'cell' in message and 'default' in message
    assert all(value not in message for value in (X, Y, '65001', '65002', '65009'))


def test_ios_global_rewrite_keeps_a_vrf_address_family_claim(monkeypatch):
    adapter = adapters.for_action(GLOBAL[IOS])
    produce = adapter.to_assertions

    def with_vrf_claim(device, fields, binding):
        items = produce(device, fields, binding)
        # SYNTHETIC earlier claim for address-family ipv4 vrf CVAF. The current
        # IOS adapter does not admit that task form; its cell still bounds retirement.
        return [replace(item, subject=replace(item.subject, cell=CVAF))
                if fields['state'] == 'merged' and item.peer == Y else item for item in items]

    monkeypatch.setattr(adapter, 'to_assertions', with_vrf_claim)
    items, audit = compile_audit(tasks(IOS))
    kept, = [item for item in items if item.peer == Y]
    assert kept.cell == CVAF and kept.state == 'merged' and kept.sources == (1,)
    assert audit[0].retired == () and CVAF not in audit[0].reached_cells


def test_eos_vrf_only_rewrite_audits_the_retired_default_cell():
    records = [global_task(EOS, '65001', [peer(Y, 65009)], state='merged'),
               global_task(EOS, '65001', vrfs={'CVAF': [peer(X, 65002)]}, sequence=2)]
    items, audit = compile_audit(records)
    assert audit[0].retired == (c.SubjectKey('eos-01', bgp.CELL, Y),)
    assert set(audit[0].reached_cells) == {bgp.CELL, CVAF}
    # The reached-cell claim is added by the next category change. Its concrete
    # shape already exists; the core check must accept it and reject its omission.
    cover = bgp._make('eos-01', bgp.NEIGHBOR_UNNAMED_ABSENT, '', {'named': ()}, bgp.CELL)
    assert validate_audit(audit, items, [cover]) is None
    with pytest.raises(engine.RetirementIntegrityError, match='cell'):
        validate_audit(audit, items, [])
    wrong = Obligation('vrf-cover', 'eos-01', 'bgp.vrf.unnamed_absent', '',
                       {'named': ('CVAF',)}, cell=bgp.CELL, category='bgp')
    with pytest.raises(engine.RetirementIntegrityError, match='cell'):
        validate_audit(audit, items, [wrong])


def test_eos_dropped_vrf_audit_retains_the_cell_and_accepts_vrf_absence():
    records = [global_task(EOS, '65001', vrfs={'CVAF': [peer(Y, 65009)]}, state='merged'),
               global_task(EOS, '65001', [peer(X, 65002)], sequence=2)]
    items, audit = compile_audit(records)
    assert all(item.cell != CVAF for item in items)
    assert audit[0].retired == (c.SubjectKey('eos-01', CVAF, ''), c.SubjectKey('eos-01', CVAF, Y))
    assert CVAF in audit[0].reached_cells
    # SYNTHETIC obligation until the SubsetOf and EOS category commits add its rows.
    cover = Obligation('vrf-cover', 'eos-01', 'bgp.vrf.unnamed_absent', '',
                       {'named': ('default',)}, cell=bgp.CELL, category='bgp')
    assert validate_audit(audit, items, [cover]) is None
    with pytest.raises(engine.RetirementIntegrityError, match='cell'):
        validate_audit(audit, items, [replace(cover, expected={'named': ('CVAF', 'default')})])
    with pytest.raises(engine.RetirementIntegrityError, match='cell'):
        validate_audit([replace(audit[0], platform=IOS)], items, [cover])


def test_vrf_absence_needs_declared_whole_vrf_removal(monkeypatch):
    records = [global_task(EOS, '65001', vrfs={'CVAF': [peer(Y, 65009)]}, state='merged'),
               global_task(EOS, '65001', [peer(X, 65002)], sequence=2)]
    items, audit = compile_audit(records)
    cover = Obligation('vrf-cover', 'eos-01', 'bgp.vrf.unnamed_absent', '',
                       {'named': ('default',)}, cell=bgp.CELL, category='bgp')
    monkeypatch.setattr(adapters.for_action(GLOBAL[EOS]), 'retirement_vrf_absence', False, raising=False)
    with pytest.raises(engine.RetirementIntegrityError, match='cell'):
        validate_audit(audit, items, [cover])


def test_only_the_whole_vrf_removing_binding_declares_vrf_absence():
    assert getattr(adapters.for_action(GLOBAL[EOS]), 'retirement_vrf_absence', False) is True
    assert getattr(adapters.for_action(GLOBAL[IOS]), 'retirement_vrf_absence', False) is False


@pytest.mark.parametrize('platform', [IOS, EOS], ids=['ios', 'eos'])
def test_later_merged_recreation_keeps_its_claim_and_seals(tmp_path, platform):
    records = [*tasks(platform), global_task(platform, '65001', [peer(Y, 65009)], state='merged', sequence=3)]
    items, audit = compile_audit(records)
    fresh, = [item for item in items if item.peer == Y]
    assert fresh.state == 'merged' and fresh.sources == (3,)
    cover, = [item for item in obligations.derive(items) if item.kind == bgp.NEIGHBOR_UNNAMED_ABSENT]
    assert Y in cover.expected['named']
    assert audit[0].retired == (fresh.subject,)
    assert validate_audit(audit, items, [cover]) is None
    plan, stored = seal(tmp_path, records)
    assert plan.problems == [] and stored['problems'] == []


def test_seal_check_refuses_an_out_of_block_retirement_even_with_a_cover():
    items, audit = compile_audit(tasks(IOS))
    outside = c.SubjectKey('ios-01', CVAF, Y)
    corrupted = replace(audit[0], retired=(outside,), reached_cells=(*audit[0].reached_cells, CVAF))
    cover = bgp._make('ios-01', bgp.NEIGHBOR_UNNAMED_ABSENT, '', {'named': ()}, CVAF)
    with pytest.raises(engine.RetirementIntegrityError, match='outside.*block'):
        validate_audit([corrupted], items, [cover])


def test_vrf_absence_cannot_cover_a_vrf_the_rewrite_named():
    records = [global_task(EOS, '65001', vrfs={'CVAF': [peer(Y, 65009)]}, state='merged'),
               global_task(EOS, '65001', vrfs={'CVAF': [peer(X, 65002)]}, sequence=2)]
    items, audit = compile_audit(records)
    wrong = Obligation('vrf-cover', 'eos-01', 'bgp.vrf.unnamed_absent', '',
                       {'named': ('default',)}, cell=bgp.CELL, category='bgp')
    with pytest.raises(engine.RetirementIntegrityError, match='cell'):
        validate_audit(audit, items, [wrong])


def test_recreation_in_another_cell_does_not_cover_the_retired_subject():
    records = [*tasks(EOS), global_task(EOS, '65001', vrfs={'CVAF': [peer(Y, 65009)]},
                                      state='merged', sequence=3)]
    items, audit = compile_audit(records)
    assert any(item.peer == Y and item.cell == CVAF for item in items)
    with pytest.raises(engine.RetirementIntegrityError, match='cell'):
        validate_audit(audit, items, [])


@pytest.mark.parametrize('changed', [
    {'device': 'other'}, {'cell': CVAF}, {'kind': bgp.PROCESS_PRESENT},
    {'cell': c.Cell.from_dict({**bgp.CELL.to_dict(), 'afi': 'ipv6'})},
    {'expected': {'named': (X, Y)}}, {'expected': {}}, {'expected': {'named': X}},
])
def test_a_retired_subject_needs_the_same_device_cell_and_exclusion(changed):
    items, audit = compile_audit(tasks(IOS))
    cover, = [item for item in obligations.derive(items) if item.kind == bgp.NEIGHBOR_UNNAMED_ABSENT]
    with pytest.raises(engine.RetirementIntegrityError, match='cell'):
        validate_audit(audit, items, [replace(cover, **changed)])


def test_neighbor_absence_cannot_cover_empty_block_subject():
    items, audit = compile_audit(tasks(IOS))
    rewrite, = audit
    cover, = [item for item in obligations.derive(items) if item.kind == bgp.NEIGHBOR_UNNAMED_ABSENT]
    subject = c.SubjectKey(rewrite.device, bgp.CELL, '')
    binding = bindings.get('bgp', IOS)
    assert not engine._covers_retirement(rewrite, subject, cover, binding)
    assert engine._covers_retirement(rewrite, replace(subject, key=Y), cover, binding)
