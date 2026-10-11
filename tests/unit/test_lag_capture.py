"""Resource-module arguments reach LAG intent through the actual callback."""
from types import SimpleNamespace

import pytest
from ansible_collections.converg.verify.plugins.callback import capture
from ansible_collections.converg.verify.plugins.plugin_utils import planning, spool
from test_capture_arguments import make_result
from test_seal_logic import HOSTVARS

IOS, EOS = 'cisco.ios.ios', 'arista.eos.eos'
MODULES = [(platform, resource) for platform in (IOS, EOS)
           for resource in ('lag_interfaces', 'lacp', 'lacp_interfaces')]


@pytest.fixture
def recorder(tmp_path, monkeypatch):
    import vendor_shapes  # noqa: F401 (makes installed vendor collections importable)

    monkeypatch.setenv(spool.ENV_BASE_DIR, str(tmp_path))
    spool.close_run()
    spool.clear_capture_failure()
    instance = capture.CallbackModule()
    instance.v2_playbook_on_start(SimpleNamespace(_file_name='lag.yml'))
    yield instance
    spool.close_run()
    spool.clear_capture_failure()


def module_task(platform, resource, state):
    ios = platform == IOS
    vendor, member, bundle = ('ios', 'Gi3', 'Po5') if ios else ('eos', 'Et2', 'Po6')
    configs = {
        'lag_interfaces': [{'name': bundle, 'members': [{'member': member, 'mode': 'active'}]}],
        'lacp': {'system': {'priority': 4096}},
        'lacp_interfaces': [{'name': member, 'port_priority': 100, **({} if ios else {'timer': 'fast'})}],
    }
    namespace = 'cisco.ios' if ios else 'arista.eos'
    return f'{namespace}.{vendor}_{resource}', {'state': state, 'config': configs[resource]}, vendor + '-01'


@pytest.mark.parametrize('platform,resource', MODULES)
@pytest.mark.parametrize('state', ['merged', 'replaced'])
@pytest.mark.parametrize('invocation', [True, False])
def test_lag_callback_records_native_and_rebuilt_arguments(recorder, platform, resource, state, invocation):
    action, args, host = module_task(platform, resource, state)
    payload = {'changed': True}
    if invocation:
        payload['invocation'] = {'module_args': args}
    result = make_result(action, args, payload)
    result.host = SimpleNamespace(get_name=lambda: host)
    recorder.v2_playbook_on_task_start(result.task, False)
    recorder.v2_runner_on_ok(result)
    records = spool.read_tasks(spool.require_run())
    assert len(records) == 1
    assert records[0]['args_available'] is True
    plan = planning.build_plan(records, HOSTVARS, preservation_enabled=False)
    assert not plan.problems, plan.problems
    assert plan.obligations and all(item.category == 'lag' for item in plan.obligations)
    expected = {item.kind: item.expected for item in plan.obligations}
    if resource == 'lacp':
        assert expected['lag.lacp.system_priority'] == {'system_priority': 4096}
    elif resource == 'lacp_interfaces':
        assert expected['lag.lacp.port_priority'] == {'actor_port_priority': 100}
        if platform == EOS:
            assert expected['lag.lacp.rate'] == {'rate': 'fast'}
    else:
        assert expected['lag.member.mode'] == {'mode': 'active'}
        if state == 'replaced':
            assert expected['lag.bundle.members'] == {
                'members': ('GigabitEthernet3' if platform == IOS else 'Ethernet2',)}


@pytest.mark.parametrize('platform', [IOS, EOS])
def test_lacp_callback_drops_unclaimed_system_values(recorder, platform):
    action, args, host = module_task(platform, 'lacp', 'merged')
    secret = 'unclaimed-lacp-value-must-not-reach-storage'
    # SYNTHETIC failed invocation: unknown leaves still must not be stored.
    args['config']['system']['unclaimed_note'] = secret
    result = make_result(action, args, {'failed': True, 'invocation': {'module_args': args}})
    result.host = SimpleNamespace(get_name=lambda: host)
    recorder.v2_playbook_on_task_start(result.task, False)
    recorder.v2_runner_on_failed(result)
    run = spool.require_run()
    records = spool.read_tasks(run)
    assert len(records) == 1
    assert records[0]['fields']['config'] == [{'system': {'priority': 4096}}]
    assert 'config.system.unclaimed_note' in records[0]['fields']['leaf_paths']
    assert secret not in ''.join(path.read_text() for path in run.path.iterdir() if path.is_file())
