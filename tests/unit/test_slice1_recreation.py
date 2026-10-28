"""A later EOS merge recreates the exact retired VRF block subject."""

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import (
    adapters,
    bindings,
    deciding,
    engine,
    intent,
    obligations,
    planning,
    spool,
)
from test_bgp_replaced import (
    CONFIG,
    CVAF,
    EOS,
    FIXTURES,
    GLOBAL,
    HOSTVARS,
    action,
    commands,
    decided_run,
    enforce_action,
    global_task,
    observe,
    peer,
)


def records():
    return [
        global_task(EOS, '65002', vrfs={'CVAF': [peer('10.255.95.1', 65001)]}),
        global_task(EOS, '65002', [peer('10.100.0.1', 65001)], sequence=2),
        global_task(EOS, '65002', vrfs={'CVAF': [peer('10.255.95.1', 65001)]}, state='merged', sequence=3),
    ]


def test_review_recreation_seals_and_enforces(tmp_path, monkeypatch):
    spool.close_run()
    spool.clear_capture_failure()
    try:
        run = spool.open_run(base_dir=tmp_path / 'capture')
        for record in records():
            spool.append_task(run, record)
        plan, count = planning.seal_capture(run, HOSTVARS, preservation_enabled=False)
        assert count == 3 and not plan.problems
        spool.close_run()
        plan.observation_started_at = 0
        raw = (CONFIG / 'eos_with_new_vrf.txt').read_text().replace('NEW', 'CVAF')
        captures = {
            **commands(EOS, raw, (FIXTURES / 'eos_bgp_summary_established.json').read_text()),
            **commands(EOS, raw, (FIXTURES / 'bgp_vrf' / 'eos_established.json').read_text(), CVAF),
        }
        sealed, fragments, _ = observe(plan, captures)
        result = deciding.reconcile(sealed, fragments)
        assert result.status == 'PASS', result.summary
        decided_run(tmp_path, monkeypatch, sealed, fragments)
        assert action(enforce_action, monkeypatch).run()['converg_status'] == 'PASS'
    finally:
        spool.close_run()
        spool.clear_capture_failure()


def test_merged_block_has_no_reset_or_rewrite():
    adapter = adapters.for_action(GLOBAL[EOS])
    assertions = adapter.to_assertions('eos-01', records()[-1]['fields'], bindings.get('bgp', EOS))
    block, = [item for item in assertions if item.subject.cell == CVAF and item.subject.key == '']
    assert block.block is None and block.resets is None
    assert {name: block.get(name) for name in ('present', 'local_as')} == {'present': True, 'local_as': 65002}


def test_unrecreated_neighbor_still_needs_cover():
    tasks = records()
    tasks[-1] = global_task(EOS, '65002', vrfs={'CVAF': [peer('10.255.95.2', 65001)]}, state='merged', sequence=3)
    audit = []
    items = intent.compile_intent([planning.captured_task(record) for record in tasks], retirement_audit=audit)
    derived = obligations.derive(items)
    with pytest.raises(engine.RetirementIntegrityError):
        engine.validate_retirements(audit, items, derived, bindings.REGISTRY)


def test_default_only_merge_has_no_block():
    adapter = adapters.for_action(GLOBAL[EOS])
    record = global_task(EOS, '65002', [peer('10.100.0.1', 65001)], state='merged')
    assertions = adapter.to_assertions('eos-01', record['fields'], bindings.get('bgp', EOS))
    assert len(assertions) == 1 and assertions[0].subject.key == '10.100.0.1'
