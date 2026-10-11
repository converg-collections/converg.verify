"""TLS trust and the closed transport set at the observation boundary."""
import base64
import json
from copy import deepcopy
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import certifi
import pytest
from ansible_collections.converg.verify.plugins.action import observe as observe_action
from ansible_collections.converg.verify.plugins.plugin_utils import deciding, observing, spool
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import api_reader
from ansible_collections.converg.verify.plugins.plugin_utils.packs import ios
from support.ledger import anchor_run
from test_cluster_advertisement import bodies, execute, plan_for
from test_cluster_reader import kubeconfig as reader_config
from test_deciding import PLAN, action, fragment, seal


@pytest.fixture
def kubeconfig(tmp_path):
    return reader_config.__wrapped__(tmp_path)


@pytest.mark.parametrize('trust', ['disabled', 'embedded', 'bundle', 'system'])
def test_tls_trust_through_observe(monkeypatch, tmp_path, kubeconfig, trust):
    path = Path(kubeconfig['converg_kubeconfig'])
    value = json.loads(path.read_text())
    cluster = value['clusters'][0]['cluster']
    if trust == 'disabled':
        cluster['insecure-skip-tls-verify'] = True
    elif trust == 'embedded':
        cluster['certificate-authority-data'] = base64.b64encode(Path(certifi.where()).read_bytes()).decode()
    elif trust == 'bundle':
        cluster['certificate-authority'] = certifi.where()
    path.write_text(json.dumps(value))
    data = bodies()
    plan = plan_for(data)
    plan.sampling_policy = replace(plan.sampling_policy, read_timeout=5, acquisition_budget=5, deadline=5, overall_horizon=10)
    result, calls, observed, _ = execute(monkeypatch, tmp_path, kubeconfig, data, plan=plan)
    if trust == 'disabled':
        assert calls == []
        assert result.status == 'FAIL'
        assert result.codes == ['OBSERVATION_FAILED']
        assert observed['observations']
        assert all(item['error'] == 'read failed: RuntimeError: cluster_credentials_invalid: TLS verification disabled'
                   and not item['rounds'] for item in observed['observations'])
    else:
        assert result.status == 'PASS', result.summary
        assert len(calls) == 21


@pytest.mark.parametrize('transport', ['cliconf', 'kubernetes'])
def test_platform_accepts_declared_transports(transport):
    assert replace(ios.PLATFORM, transport=transport).transport == transport


@pytest.mark.parametrize('transport', ['unknown', '', 'Kubernetes', None, False, [], {}])
def test_platform_refuses_unknown_transport(transport):
    with pytest.raises(ValueError) as error:
        replace(ios.PLATFORM, transport=transport)
    assert str(error.value) == 'unsupported platform transport'


@pytest.mark.parametrize('transport', ['cliconf', 'kubernetes', 'unknown'])
def test_action_dispatches_only_declared_transports(monkeypatch, tmp_path, transport):
    # Bypass the declaration constructor to exercise the action's own refusal.
    monkeypatch.setattr(ios, 'PACK', replace(ios.PACK, declaration=SimpleNamespace(**{
        **vars(ios.PLATFORM), 'transport': transport})))
    calls = []
    variables = {'converg_kubeconfig': 'declared-path', 'converg_context': 'declared-context'}

    def socket_reader(path, command, timeout):
        calls.append(('cliconf', path, command, timeout))
        return 'socket response'

    def api_factory(hostvars):
        calls.append(('credentials', hostvars))

        def read(command, timeout):
            calls.append(('kubernetes', command, timeout))
            return 'API response'

        read.credential = 'converg-reader'
        return read

    def observe(device, pack, mine, reader, **kwargs):
        calls.append(('response', reader('declared request', 1)))
        return [], 0

    monkeypatch.setattr(observe_action, '_read', socket_reader)
    monkeypatch.setattr(api_reader, 'Reader', api_factory)
    monkeypatch.setattr(observing, 'observe_device', observe)
    spool.close_run()
    run = spool.open_run(base_dir=tmp_path / 'spool')
    try:
        spool.seal_run(run)
        plan = seal({**deepcopy(PLAN), 'run_id': run.token})
        spool.write_document(run, 'plan', plan)
        anchor_run(run)
        observer = action(observe_action, monkeypatch)
        observer._task.delegate_to = 'ios-01'
        observer._connection = SimpleNamespace(socket_path='declared-socket')
        result = observer.run(task_vars={'hostvars': {'ios-01': variables}})
        if transport == 'unknown':
            assert result == {'changed': False, 'failed': True, 'msg': 'unsupported platform transport'}
            assert calls == []
            assert not (run.path / (observing.observation_document_name('ios-01') + '.json')).exists()
        elif transport == 'cliconf':
            assert calls == [('cliconf', 'declared-socket', 'declared request', 1), ('response', 'socket response')]
            assert 'converg_credentials' not in result
            assert not result.get('failed')
        else:
            assert calls == [('credentials', variables), ('kubernetes', 'declared request', 1), ('response', 'API response')]
            assert result['converg_credentials'] == 'converg-reader'
            assert not result.get('failed')
    finally:
        spool.close_run()


@pytest.mark.parametrize('transport', ['cliconf', 'kubernetes', 'unknown'])
def test_reconcile_checks_only_kubernetes_history(monkeypatch, transport):
    # A substituted declaration proves that future transports cannot inherit API checks.
    monkeypatch.setattr(ios, 'PACK', replace(ios.PACK, declaration=SimpleNamespace(**{
        **vars(ios.PLATFORM), 'transport': transport})))
    calls = []

    def history(observations, reads):
        calls.append((observations, reads))
        raise ValueError('cluster_identity_changed: identity differs across observation rounds')

    monkeypatch.setattr(api_reader, 'validate_history', history)
    result = deciding.reconcile(PLAN, [fragment()])
    if transport == 'kubernetes':
        assert len(calls) == 1
        assert calls[0][0] and calls[0][1]
        assert result.status == 'FAIL' and 'INTEGRITY_FAILED' in result.codes
    else:
        assert calls == []
        assert result.status == 'PASS', result.summary
