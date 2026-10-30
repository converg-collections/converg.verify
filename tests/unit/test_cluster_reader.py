"""The cluster transport stores identity, never credentials or client exceptions."""
import json
from types import SimpleNamespace
from urllib.parse import urlsplit

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import bindings, observing
from ansible_collections.converg.verify.plugins.plugin_utils.bindings.api_reader import Reader
from ansible_collections.converg.verify.plugins.plugin_utils.packs import openshift
from ansible_collections.converg.verify.plugins.plugin_utils.records import ReadInstance
from test_observing import Clock

TOKEN = 'test-token'
UID = '225752c3-544a-426b-8ab2-e6d9599664cc'
CLUSTER = '4ca3a1b5-d00f-430d-bb4e-fa98158fbf9b'


def identity_bodies():
    return [{"metadata": {"uid": UID, "annotations": {"private": TOKEN}}},
            {"spec": {"clusterID": CLUSTER}, "status": {"desired": {
                "version": "4.22.15", "image": "quay.io/release@sha256:" + 'a' * 64}}}]


@pytest.fixture
def kubeconfig(tmp_path):
    path = tmp_path / 'reader-config'
    path.write_text(json.dumps({"apiVersion": "v1", "kind": "Config",
        "clusters": [{"name": "cluster", "cluster": {"server": "https://cluster.example:6443"}}],
        "users": [{"name": "converg-reader", "user": {"token": TOKEN}}],
        "contexts": [{"name": "converg-reader", "context": {"cluster": "cluster", "user": "converg-reader"}}],
        "current-context": "converg-reader"}))
    return {"converg_kubeconfig": str(path), "converg_context": "converg-reader"}


def observe_identity(reader):
    read = openshift.IDENTITY
    instance = ReadInstance.create('sno', openshift.PLATFORM.platform, read.read_id, read.cell, {}, read.command)
    return observing.observe_device('sno', openshift.PACK, [], reader, reads=[instance],
        policy=observing.SamplingPolicy(initial_delay=0, interval=0), started_at=0,
        now=lambda: 1, utcnow=lambda: '2026-10-07T00:00:00Z', sleep=lambda _: None)


@pytest.mark.parametrize('failure', [None, 401, 403, 'timeout', 'tls'])
def test_token_through_real_observe(monkeypatch, kubeconfig, failure, capsys):
    from kubernetes.client.exceptions import ApiException
    from kubernetes.client.rest import RESTClientObject

    bodies = identity_bodies()
    calls = []

    def http(self, method, url, **kw):
        path = urlsplit(url).path
        calls.append((path, method, {key: value for key, value in kw.items() if key != 'headers'}))
        assert TOKEN in kw['headers']['authorization']
        assert method == 'GET' and kw['_request_timeout'] > 0
        if type(failure) is int:
            error = ApiException(status=failure, reason=TOKEN)
            error.body = TOKEN.encode()
            raise error
        if failure is not None:
            from urllib3.exceptions import ReadTimeoutError, SSLError
            raise ReadTimeoutError(None, None, TOKEN) if failure == 'timeout' else SSLError(TOKEN)
        return SimpleNamespace(data=json.dumps(bodies.pop(0)).encode(),
                               getheader=lambda name: TOKEN, release_conn=lambda: None)

    monkeypatch.setattr(RESTClientObject, 'request', http)
    reader = Reader(kubeconfig)
    observations, rounds = observe_identity(reader)
    assert not reader.client.configuration.debug and reader.client.configuration.retries == 0
    output = json.dumps([o.to_dict() for o in observations])
    assert TOKEN not in output
    assert TOKEN not in ''.join(capsys.readouterr())
    assert rounds == (1 if failure is None else 0)
    assert len(calls) == (2 if failure is None else 1)
    if type(failure) is int:
        assert f'HTTP {failure}' in output
    if failure is None:
        value = observations[0].rounds[0].value
        assert value['namespace_uid'] == UID and value['credential'] == 'converg-reader'


@pytest.mark.parametrize('elapsed', [0.02, 0.1, 0.11])
def test_identity_request_budget_uses_the_observation_clock(monkeypatch, kubeconfig, elapsed):
    from kubernetes.client.rest import RESTClientObject

    clock = Clock()
    bodies = identity_bodies()
    timeouts = []

    def http(self, method, url, **kwargs):
        timeouts.append(kwargs['_request_timeout'])
        clock.sleep(elapsed if len(timeouts) == 1 else 0.005)
        return SimpleNamespace(data=json.dumps(bodies.pop(0)).encode(), getheader=lambda name: None,
                               release_conn=lambda: None)

    monkeypatch.setattr(RESTClientObject, 'request', http)
    read = openshift.IDENTITY
    instance = ReadInstance.create('sno', openshift.PLATFORM.platform, read.read_id, read.cell, {}, read.command)
    observations, rounds = observing.observe_device(
        'sno', openshift.PACK, [], Reader(kubeconfig, now=clock.now), reads=[instance], started_at=clock.now(),
        policy=observing.SamplingPolicy(initial_delay=0, interval=0, deadline=0.2,
                                       acquisition_budget=0.2, overall_horizon=1, read_timeout=0.1),
        now=clock.now, sleep=clock.sleep)
    if elapsed < 0.1:
        assert rounds == 1
        assert timeouts == pytest.approx([0.1, 0.1 - elapsed])
        assert observations[0].rounds[0].value['namespace_uid'] == UID
    else:
        assert rounds == 0
        assert timeouts == [0.1]
        assert observations[0].error == 'read failed: RuntimeError: cluster_request_failed: request budget exhausted'


def test_identity_is_shared_and_non_enumerating():
    read = bindings.declared_read(openshift.PLATFORM.platform, 'platform.identity')
    assert read is openshift.IDENTITY and not read.enumerates and not read.cell.dimensions
    assert read.schema is openshift.validate_identity


def test_reader_refuses_undeclared_request(kubeconfig):
    reader = Reader(kubeconfig)
    with pytest.raises(RuntimeError, match='request is not declared'):
        reader('POST /api/v1/secrets', 1)
    assert reader.client is None


def test_missing_dependency_is_named(monkeypatch, kubeconfig):
    import builtins

    original = builtins.__import__

    def blocked(name, *args, **kwargs):
        if name == 'kubernetes':
            raise ImportError(TOKEN)
        return original(name, *args, **kwargs)

    monkeypatch.setattr(builtins, '__import__', blocked)
    observations, count = observe_identity(Reader(kubeconfig))
    output = json.dumps([o.to_dict() for o in observations])
    assert count == 0 and 'cluster_client_missing' in output and TOKEN not in output


@pytest.mark.parametrize('field', ['namespace_uid', 'cluster_id', 'version', 'image', 'server', 'credential', 'extra'])
def test_identity_schema_refuses_untyped_values(field):
    bodies = identity_bodies()
    value = openshift.parse_identity(json.dumps({'namespace': bodies[0], 'version': bodies[1],
        'server': 'https://cluster.example:6443', 'credential': 'converg-reader'}))
    value[field] = {'untyped': TOKEN}
    with pytest.raises(ValueError):
        openshift.validate_identity(value)


def test_parser_never_quotes_body():
    with pytest.raises(Exception) as error:
        openshift.parse_identity(TOKEN)
    assert TOKEN not in str(error.value)


def test_identity_attaches_to_every_obligation(monkeypatch):
    from ansible_collections.converg.verify.plugins.plugin_utils import packs, planning
    from ansible_collections.converg.verify.plugins.plugin_utils.packs import ios
    from test_seal_logic import HOSTVARS, bgp_task

    monkeypatch.setitem(bindings._READ_REGISTRY, (ios.PLATFORM.platform, 'platform.identity', openshift.IDENTITY.cell), openshift.IDENTITY)
    plan = planning.build_plan([bgp_task(1, 'ios-01', '10.100.0.2', '65002', '65001')], HOSTVARS)
    identity = next(r for r in plan.reads if r.read_id == 'platform.identity')
    assert all(identity.read in obligation.reads for obligation in plan.obligations)
    assert plan.reads[0] == identity
    assert packs.get(ios.PLATFORM.platform).transport == 'cliconf'
    assert openshift.PLATFORM.transport == 'kubernetes'
    assert planning.network_hosts({'sno': {'converg_platform': 'kubernetes'}}) == {'sno': 'openshift'}


def test_explicit_fallback_is_named(monkeypatch, kubeconfig):
    from kubernetes.client.rest import RESTClientObject

    bodies = identity_bodies()
    monkeypatch.setattr(RESTClientObject, 'request', lambda *args, **kwargs: SimpleNamespace(
        data=json.dumps(bodies.pop(0)).encode(), getheader=lambda name: None, release_conn=lambda: None))
    reader = Reader({**kubeconfig, 'converg_credential_source': 'automation-kubeconfig-fallback'})
    observations, count = observe_identity(reader)
    assert count == 1
    assert observations[0].rounds[0].value['credential'] == 'automation-kubeconfig-fallback'


def test_configuration_error_is_fixed(monkeypatch, kubeconfig):
    from kubernetes import config

    def fail(**kwargs):
        raise RuntimeError(TOKEN)

    monkeypatch.setattr(config, 'load_kube_config', fail)
    observations, count = observe_identity(Reader(kubeconfig))
    output = json.dumps([o.to_dict() for o in observations])
    assert count == 0 and 'cluster_credentials_invalid' in output and TOKEN not in output


def test_manifest_is_exact_read_only_role():
    from pathlib import Path

    import yaml

    documents = yaml.safe_load((Path(__file__).parents[2] / 'files/openshift-reader.yml').read_text())['items']
    role = next(item for item in documents if item['kind'] == 'ClusterRole')
    assert all(set(rule['verbs']) == {'get', 'list'} for rule in role['rules'])
    assert {resource for rule in role['rules'] for resource in rule['resources']} == {
        'routeadvertisements', 'frrconfigurations', 'frrnodestates', 'bgpsessionstates',
        'nodes', 'namespaces', 'clusterversions'}


def test_cluster_action_uses_host_credentials_without_socket(monkeypatch, tmp_path, kubeconfig):
    from time import monotonic

    from ansible_collections.converg.verify.plugins.action import observe as observe_action
    from ansible_collections.converg.verify.plugins.plugin_utils import planning, spool
    from kubernetes.client.rest import RESTClientObject
    from support.ledger import anchor_run
    from test_deciding import action

    bodies = identity_bodies()
    seen = []

    def http(self, method, url, **kwargs):
        path = urlsplit(url).path
        seen.append(path)
        assert TOKEN in kwargs['headers']['authorization']
        return SimpleNamespace(data=json.dumps(bodies.pop(0)).encode(), getheader=lambda name: None,
                               release_conn=lambda: None)

    monkeypatch.setattr(RESTClientObject, 'request', http)
    spool.close_run()
    run = spool.open_run(base_dir=tmp_path / 'spool')
    try:
        spool.seal_run(run)
        read = openshift.IDENTITY
        instance = ReadInstance.create('sno', 'openshift', read.read_id, read.cell, {}, read.command)
        plan = planning.Plan(run_id=run.token, observation_started_at=monotonic(), devices=['sno'],
            reads=[instance], packs={'sno': 'openshift'}, sampling_policy=planning.SamplingPolicy(initial_delay=0))
        spool.write_document(run, 'plan', {**plan.to_dict(), 'digest': plan.digest()})
        anchor_run(run)
        observer = action(observe_action, monkeypatch)
        observer._task.delegate_to = 'sno'
        observer._connection = SimpleNamespace()
        result = observer.run(task_vars={'hostvars': {'sno': kubeconfig}, 'converg_kubeconfig': 'unused'})
        assert result['converg_rounds'] == 1 and result['converg_credentials'] == 'converg-reader'
        assert len(seen) == 2
        for path in run.path.rglob('*'):
            if path.is_file():
                assert TOKEN.encode() not in path.read_bytes()
    finally:
        spool.close_run()


def test_collection_loads_without_cluster_client():
    import subprocess
    import sys
    from pathlib import Path

    code = '''
import builtins
import sys
sys.path.insert(0, sys.argv[1])
original = builtins.__import__
def blocked(name, *args, **kwargs):
    if name == 'kubernetes' or name.startswith('kubernetes.'):
        raise ImportError('client deliberately unavailable')
    return original(name, *args, **kwargs)
builtins.__import__ = blocked
from ansible_collections.converg.verify.plugins.plugin_utils import planning, packs
assert packs.for_platform('cisco.ios.ios') is not None
assert planning.network_hosts({'router': {'ansible_network_os': 'eos'}}) == {'router': 'arista.eos.eos'}
'''
    result = subprocess.run([sys.executable, '-c', code, str(Path(__file__).parents[2] / '.collections')],
                            capture_output=True, text=True, check=False)
    assert result.returncode == 0, result.stderr


def test_shipped_reader_role_has_only_declared_read_permissions():
    from pathlib import Path

    import yaml

    manifest = yaml.safe_load((Path(__file__).resolve().parents[2] / 'files/openshift-reader.yml').read_text())
    role = next(item for item in manifest['items'] if item['kind'] == 'ClusterRole')
    resources = {(group, resource, verb) for rule in role['rules'] for group in rule['apiGroups']
                 for resource in rule['resources'] for verb in rule['verbs']}
    expected = {'k8s.ovn.org': ['routeadvertisements'],
                'frrk8s.metallb.io': ['frrconfigurations', 'frrnodestates', 'bgpsessionstates'],
                '': ['nodes', 'namespaces'], 'config.openshift.io': ['clusterversions']}
    assert resources == {(group, resource, verb) for group, names in expected.items()
                         for resource in names for verb in ('get', 'list')}
    assert {item['kind'] for item in manifest['items']} == {'ServiceAccount', 'ClusterRole', 'ClusterRoleBinding'}


@pytest.mark.parametrize('source', ['credential_plugin', 'request', 'warning'])
def test_client_diagnostics_never_print_credentials(monkeypatch, kubeconfig, source, caplog, capsys, recwarn):
    import logging
    import sys
    import warnings
    from pathlib import Path

    from kubernetes.client.exceptions import ApiException
    from kubernetes.client.rest import RESTClientObject

    if source == 'credential_plugin':
        path = Path(kubeconfig['converg_kubeconfig'])
        value = json.loads(path.read_text())
        value['users'][0]['user'] = {'exec': {'apiVersion': 'client.authentication.k8s.io/v1beta1',
            'command': sys.executable, 'args': ['-c', f'import sys; sys.stderr.write({TOKEN!r}); sys.exit(1)']}}
        path.write_text(json.dumps(value))

    def http(*args, **kwargs):
        if source == 'request':
            logging.getLogger("kubernetes.client").error(TOKEN)
        if source == 'warning':
            warnings.warn(TOKEN, RuntimeWarning, stacklevel=1)
        error = ApiException(status=401, reason=TOKEN)
        error.body = TOKEN.encode()
        raise error

    monkeypatch.setattr(RESTClientObject, 'request', http)
    previous = logging.root.manager.disable
    observations, count = observe_identity(Reader(kubeconfig))
    output = json.dumps([item.to_dict() for item in observations])
    assert count == 0 and 'HTTP 401' in output
    assert TOKEN not in output + caplog.text + ''.join(capsys.readouterr())
    assert all(TOKEN not in str(item.message) for item in recwarn)
    assert logging.root.manager.disable == previous
