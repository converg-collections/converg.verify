"""Synthetic transport damage must not prove neighbor absence."""
import json

import pytest
from ansible.errors import AnsibleError
from ansible_collections.converg.verify.plugins.plugin_utils import artifact, deciding, spool
from ansible_collections.converg.verify.plugins.plugin_utils.packs.base import PackError
from test_bgp_config import EOS, IOS, PARSE
from test_bgp_replaced import (
    FIXTURES,
    action,
    commands,
    decided_run,
    enforce_action,
    global_task,
    observe,
    peer,
    plan_for,
)


@pytest.mark.parametrize('extra', [False, True])
@pytest.mark.parametrize('tail,code', [
    ('', None),
    (' neighbor 10.100.0.9\n', 'OBSERVATION_FAILED'),
    ('--More--\n neighbor 10.100.0.9 remote-as 65009\n', 'OBSERVATION_FAILED'),
    (' neighbor 10.100.0.9 remote-as 65009\n', 'STATE_MISMATCH'),
])
def test_review_absence_is_not_pass(tmp_path, monkeypatch, tail, code, extra):
    spool.close_run()
    spool.clear_capture_failure()
    try:
        plan = plan_for(
            global_task(IOS, '65001', [peer('10.100.0.2', 65002), peer('10.100.0.9', 65009)], state='merged'),
            global_task(IOS, '65001', [peer('10.100.0.2', 65002)], sequence=2))
        raw = (FIXTURES / 'ios_running_bgp_established.txt').read_text().rstrip() + '\n'
        if extra:
            raw += (' bgp log-neighbor-changes\n bgp graceful-restart\n no synchronization\n'
                    ' neighbor 10.100.0.2 fall-over bfd\n neighbor 10.100.0.2 advertisement-interval 0\n'
                    ' neighbor 10.100.0.2 version 4\n neighbor 10.100.0.2 ha-mode graceful-restart\n')
        summary = (FIXTURES / 'ios_bgp_summary_established.txt').read_text()
        sealed, fragments, _ = observe(plan, commands(IOS, raw + tail, summary))
        result = deciding.reconcile(sealed, fragments)
        status = 'FAIL' if code else 'PASS'
        assert result.status == status, result.summary
        if code:
            assert code in result.codes
        body, _ = deciding.build_body_and_counts(sealed, fragments)
        assert artifact.recomputed_result(result, body)['status'] == status
        if code:
            assert result.findings[0].status != 'met'
        run = decided_run(tmp_path, monkeypatch, sealed, fragments)
        assert spool.read_document(run, 'verdict')['status'] == status
        if code:
            with pytest.raises(AnsibleError, match=code):
                action(enforce_action, monkeypatch).run()
        else:
            assert action(enforce_action, monkeypatch).run()['converg_status'] == 'PASS'
    finally:
        spool.close_run()
        spool.clear_capture_failure()


@pytest.mark.parametrize('platform', [IOS, EOS])
@pytest.mark.parametrize('line', [
    ' neighbor', ' neighbor 10.0.0.9', ' neighbor 10.0.0.9 remote-as',
    ' neighbor group password', ' neighbor 10.0.0.9 description',
    ' neighbor 10.0.0.9 shutdown extra',
    ' address-family', ' bgp', ' router-id',
    ' neighb', ' no',
    ' --More--', ' neighbor 10.0.0.9 description --More--',
    'garbage', 'router', 'router bgp', 'router bgp 1 extra',
])
def test_damaged_lines_fail_value_free(platform, line):
    with pytest.raises(PackError) as caught:
        PARSE[platform]('router bgp 65001\n' + line + '\n')
    assert 'line ' in str(caught.value) and 'block ' in str(caught.value)
    assert 'secretcanary' not in str(caught.value) and '10.0.0.9' not in str(caught.value)


@pytest.mark.parametrize('header', ['router ospf 1', 'router ospfv3', 'router isis CORE'])
def test_only_eos_can_skip_other_router_blocks(header):
    raw = header + '\n unread content\nrouter bgp 65001\n'
    with pytest.raises(PackError):
        PARSE[IOS](raw)
    assert PARSE[EOS](raw)['vrfs']['default']['neighbors'] == {}


def test_pager_in_skipped_eos_block_fails():
    with pytest.raises(PackError):
        PARSE[EOS]('router ospf 1\n --More--\nrouter bgp 65001\n')


def test_skipped_ios_family_still_rejects_malformed_neighbor():
    with pytest.raises(PackError):
        PARSE[IOS]('router bgp 65001\n address-family ipv4 vrf OTHER\n  neighbor 10.0.0.9\n')


@pytest.mark.parametrize('platform', [IOS, EOS])
@pytest.mark.parametrize('attribute', ['fall-over bfd', 'advertisement-interval 0', 'version 4',
                                      'ha-mode graceful-restart', 'future-option secretcanary', 'remo'])
def test_unknown_complete_attribute_keeps_neighbor(platform, attribute):
    from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp
    raw = 'router bgp 65001\n neighbor 10.0.0.9 ' + attribute + '\n'
    parsed = PARSE[platform](raw)
    family = bgp.configuration_family('device', parsed)
    assert family.enumerated
    assert [record.subject.key for record in family.records] == ['10.0.0.9']
    assert 'secretcanary' not in str(parsed)


@pytest.mark.parametrize('platform', [IOS, EOS])
@pytest.mark.parametrize('code', [code for code in range(32) if code not in (9, 10)] + [127])
@pytest.mark.parametrize('location', [' neighbor 10.0.0.9 description {}', ' ! comment {}'])
def test_ascii_control_fails_before_discarding_text(platform, code, location):
    with pytest.raises(PackError, match='incomplete output'):
        PARSE[platform]('router bgp 65001\n' + location.format(chr(code)) + '\n')


@pytest.mark.parametrize('platform', [IOS, EOS])
def test_complete_unmodelled_statements_preserve_projection(platform):
    raw = 'router bgp 65001\n bgp log-neighbor-changes\n neighbor 10.0.0.9 remote-as 65009\n'
    extra = (' bgp graceful-restart\n no synchronization\n auto-summary\n graceful-restart\n'
             ' future-option secretcanary\n bgp log-neighbor-chang\n'
             ' neighbor 10.0.0.9 fall-over bfd\n neighbor 10.0.0.9 advertisement-interval 0\n'
             ' neighbor 10.0.0.9 version 4\n neighbor 10.0.0.9 ha-mode graceful-restart\n')
    assert PARSE[platform](raw + extra) == PARSE[platform](raw)


@pytest.mark.parametrize('sample', json.loads(
    (FIXTURES / 'bgp_vendor_samples/projections.json').read_text()), ids=lambda sample: sample['fixture'])
def test_vendor_samples_keep_pre_fix_projection(sample):
    import hashlib
    path = FIXTURES / 'bgp_vendor_samples' / sample['fixture']
    assert hashlib.sha256(path.read_bytes()).hexdigest() == sample['sha256']
    assert PARSE[IOS if sample['platform'] == 'ios' else EOS](path.read_text()) == sample['expected']


@pytest.mark.parametrize('platform', [IOS, EOS])
@pytest.mark.parametrize('attribute', ['activate extra', 'remote-as 65009 extra', 'update-source',
                                      'update-source Loopback0 extra', 'route-map NAME', 'timers 30'])
def test_known_attribute_arity_still_fails(platform, attribute):
    with pytest.raises(PackError, match='invalid neighbor form'):
        PARSE[platform]('router bgp 65001\n neighbor 10.0.0.9 ' + attribute + '\n')


@pytest.mark.parametrize('platform', [IOS, EOS])
def test_tabs_and_negated_unknown_attributes_are_complete(platform):
    parsed = PARSE[platform]('router bgp 65001\n neighbor\t10.0.0.9\tversion\t4\n'
                             ' no neighbor 10.0.0.9 future-option\n')
    assert set(parsed['vrfs']['default']['neighbors']) == {'10.0.0.9'}
