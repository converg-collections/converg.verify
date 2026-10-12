"""Recorded API objects through observation, publication, and anchored enforcement."""
import json
from copy import deepcopy
from dataclasses import replace
from pathlib import Path
from time import monotonic
from types import SimpleNamespace
from urllib.parse import urlsplit

import pytest
from ansible.errors import AnsibleError
from ansible_collections.converg.verify.plugins.action import decide as decide_action
from ansible_collections.converg.verify.plugins.action import observe as observe_action
from ansible_collections.converg.verify.plugins.plugin_utils import (
    deciding,
    engine,
    observing,
    planning,
    spool,
)
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import (
    openshift_advertisement as binding,
)
from ansible_collections.converg.verify.plugins.plugin_utils.categories import (
    advertisement as category,
)
from ansible_collections.converg.verify.plugins.plugin_utils.packs import (
    cluster_projection as projection,
)
from ansible_collections.converg.verify.plugins.plugin_utils.packs import openshift
from ansible_collections.converg.verify.plugins.plugin_utils.records import ReadInstance
from kubernetes.client.rest import RESTClientObject
from support.ledger import anchor_run
from test_cluster_reader import TOKEN
from test_cluster_reader import kubeconfig as reader_config
from test_deciding import action, enforce_action

FIXTURES = Path(__file__).parent / 'fixtures' / 'cluster'
SECRET = 'test-secret'
OBSERVE_DEVICE = observing.observe_device


@pytest.fixture
def kubeconfig(tmp_path):
    return reader_config.__wrapped__(tmp_path)


def bodies(name='baseline'):
    return json.loads((FIXTURES / (name + '.json')).read_text())


def plan_for(data):
    ra = data['routeadvertisements']['items'][0]
    parsed = projection.ra(ra)
    spec = parsed['spec']
    values = {'present': True, 'uid': parsed['uid'], 'generation': parsed['generation'],
              'record_kind': 'routeadvertisements', 'advertisements': frozenset(spec['advertisements']),
              'network_selectors': spec['networkSelectors'], 'frr_configuration_selector': spec['frrConfigurationSelector'],
              'node_selector': spec['nodeSelector']}
    subject = category.c.SubjectKey('sno', category.CELL, ra['metadata']['name'])
    intent = engine.assert_named(category.CATEGORY, binding.BINDING, subject, values, state='replaced')
    reads = [ReadInstance.create('sno', 'openshift', read.read_id, read.cell, {}, read.command)
             for read in (openshift.IDENTITY, *binding.READS)]
    obligations = [replace(item, reads=tuple(r.read for r in reads), required_samples=3)
                   for item in category.omega([intent])]
    return planning.Plan(devices=['sno'], packs={'sno': 'openshift'}, reads=reads, obligations=obligations,
        intents=[intent], sampling_policy=planning.SamplingPolicy(initial_delay=0, interval=0, deadline=0.2,
            acquisition_budget=0.2, overall_horizon=1, read_timeout=0.1),
        preservation={'enabled': False, 'started_monotonic': None, 'excluded': {}})


def execute(monkeypatch, tmp_path, kubeconfig, data, *, plan=None, failure=None, change=None):
    plan = plan or plan_for(data)
    paths = dict(zip(binding.PATHS, category.READ_NAMES))
    calls = []
    round_number = -1
    clock = SimpleNamespace(value=monotonic())

    def observe(*args, **kwargs):
        return OBSERVE_DEVICE(*args, **kwargs, now=lambda: clock.value,
                              sleep=lambda seconds: setattr(clock, 'value', clock.value + seconds))

    monkeypatch.setattr(observing, 'observe_device', observe)

    def http(self, method, url, **kwargs):
        path = urlsplit(url).path
        nonlocal round_number
        clock.value += 0.005
        calls.append((path, method, {key: value for key, value in kwargs.items() if key != 'headers'}))
        assert method == 'GET'
        assert kwargs['query_params'] == ([('limit', 500)] if path in paths else [])
        assert 0 < kwargs['_request_timeout'] <= plan.sampling_policy.read_timeout
        if failure is not None:
            raise failure
        if path == '/api/v1/namespaces/kube-system':
            round_number += 1
            body = deepcopy(data['identity_namespace'])
        elif path == '/apis/config.openshift.io/v1/clusterversions/version':
            body = deepcopy(data['identity_version'])
        else:
            body = deepcopy(data[paths[path]])
        if change:
            change(path, body, round_number)
        return SimpleNamespace(data=json.dumps(body).encode(), getheader=lambda name: 'Wed, 07 Oct 2026 00:00:00 GMT',
                               release_conn=lambda: None)

    monkeypatch.setattr(RESTClientObject, 'request', http)
    spool.close_run()
    spool.clear_capture_failure()
    run = spool.open_run(base_dir=tmp_path / 'spool')
    try:
        spool.seal_run(run)
        plan.run_id, plan.observation_started_at = run.token, clock.value
        sealed = {**plan.to_dict(), 'digest': plan.digest()}
        spool.write_document(run, 'plan', sealed)
        anchor_run(run)
        observer = action(observe_action, monkeypatch)
        observer._task.delegate_to = 'sno'
        observer._connection = SimpleNamespace()
        observed = observer.run(task_vars={'hostvars': {'sno': kubeconfig}})
        anchor_run(run)
        fragment = spool.read_anchored(run, observing.observation_document_name('sno'))
        assert SECRET not in json.dumps(fragment) and TOKEN not in json.dumps(fragment)
        result = deciding.reconcile(sealed, [fragment])
        published = action(decide_action, monkeypatch).run()
        anchor_run(run)
        error = None
        try:
            enforced = action(enforce_action, monkeypatch).run()
        except AnsibleError as exc:
            error = str(exc)
            enforced = None
        surfaces = [json.dumps(sealed), json.dumps(fragment), result.summary, str(observed), str(published), str(enforced), str(error)]
        for root in (run.path, tmp_path / 'artifacts'):
            surfaces.extend(path.read_text() for path in root.rglob('*') if path.is_file())
        assert all(SECRET not in surface and TOKEN not in surface for surface in surfaces)
        assert (enforced is not None) == (result.status == 'PASS'), error
        return result, calls, fragment, sealed
    finally:
        spool.close_run()
        spool.clear_capture_failure()


@pytest.mark.parametrize('kind', category.READ_NAMES)
def test_planted_secret_through_observe_publish_enforce(monkeypatch, tmp_path, kubeconfig, kind, capsys):
    data = bodies()
    for obj in data[kind]['items']:
        obj['metadata'].setdefault('annotations', {})['unclaimed'] = SECRET
        obj.setdefault('status', {}).setdefault('conditions', []).append({'type': 'Other', 'message': SECRET})
        if kind == 'routeadvertisements':
            for condition in obj['status']['conditions']:
                condition['message'] = SECRET
        if kind == 'frrnodestates':
            obj['status']['runningConfig'] += '\n neighbor 192.168.126.2 password ' + SECRET + '\n'
            obj['status']['unclaimed'] = SECRET
        if kind == 'frrconfigurations':
            obj.setdefault('spec', {}).setdefault('raw', {})['rawConfig'] = 'neighbor 192.168.126.2 password ' + SECRET
    result, calls, _, _ = execute(monkeypatch, tmp_path, kubeconfig, data)
    assert result.status == 'PASS', result.summary
    assert len(calls) == 21
    assert SECRET not in ''.join(capsys.readouterr())


@pytest.mark.parametrize('name,expected', [
    ('baseline', 'PASS'), ('case-c1-ra-selects-no-frrconfiguration', 'FAIL'),
    ('case-c2-router-inbound-policy-rejects', 'PASS'), ('case-c3-frrconfiguration-wrong-peer-asn', 'PASS'),
    ('case-c4-frrconfiguration-selects-no-node', 'FAIL'), ('case-c5-ra-network-not-selected', 'FAIL'),
    ('case-c6-ra-egressip-only-no-egressips', 'FAIL'), ('case-c8-router-has-better-static-route', 'PASS'),
    ('case-c9-frr-pod-restart', 'PASS'), ('case-c10-ra-spec-update-generation', 'PASS'),
])
def test_recorded_cluster_cases(monkeypatch, tmp_path, kubeconfig, name, expected):
    result, _, _, _ = execute(monkeypatch, tmp_path, kubeconfig, bodies(name))
    assert result.status == expected, result.summary
    if expected == 'FAIL':
        assert 'CONVERGENCE_TIMEOUT' in result.codes


def test_uid_mismatch_is_integrity_failure(monkeypatch, tmp_path, kubeconfig):
    data = bodies()
    plan = plan_for(data)
    data['routeadvertisements']['items'][0]['metadata']['uid'] = '00000000-0000-0000-0000-000000000001'
    result, _, _, _ = execute(monkeypatch, tmp_path, kubeconfig, data, plan=plan)
    assert result.status == 'FAIL' and 'INTEGRITY_FAILED' in result.codes


@pytest.mark.parametrize('field', ['list_version', 'object_version', 'identity'])
def test_replay_refuses_cluster_history_regression(monkeypatch, tmp_path, kubeconfig, field):
    def change(path, body, round_number):
        if field == 'identity' and path == '/api/v1/namespaces/kube-system' and round_number:
            body['metadata']['uid'] = '00000000-0000-0000-0000-000000000002'
        if path != binding.PATHS[0]:
            return
        if field == 'list_version':
            body.setdefault('metadata', {})['resourceVersion'] = str(100 - round_number)
        elif field == 'object_version':
            body['items'][0]['metadata']['resourceVersion'] = str(100 - round_number)
    result, _, _, _ = execute(monkeypatch, tmp_path, kubeconfig, bodies(), change=change)
    assert result.status == 'FAIL' and 'INTEGRITY_FAILED' in result.codes


def test_truncated_list_never_proves(monkeypatch, tmp_path, kubeconfig):
    data = bodies()
    data['nodes'].setdefault('metadata', {})['continue'] = SECRET
    result, _, fragment, _ = execute(monkeypatch, tmp_path, kubeconfig, data)
    assert result.status == 'FAIL' and 'OBSERVATION_FAILED' in result.codes
    assert 'cluster_list_truncated' in json.dumps(fragment)


@pytest.mark.parametrize('kind', category.READ_NAMES)
def test_projected_schema_rejects_raw_fields_and_types(kind):
    data = bodies()[kind]
    value = projection.parse(json.dumps({'body': data, 'date': None}), kind)
    damaged = deepcopy(value)
    damaged['raw'] = SECRET
    with pytest.raises(ValueError):
        projection.validate(damaged, kind)
    first = next(iter(value['items']))
    value['items'][first]['raw'] = SECRET
    with pytest.raises(ValueError):
        projection.validate(value, kind)


@pytest.mark.parametrize('failure', [401, 403, 'timeout', 'tls'])
def test_failing_token_through_publication(monkeypatch, tmp_path, kubeconfig, failure):
    from kubernetes.client.exceptions import ApiException
    from urllib3.exceptions import ReadTimeoutError, SSLError

    error = ApiException(status=failure, reason=TOKEN) if type(failure) is int else (
        ReadTimeoutError(None, None, TOKEN) if failure == 'timeout' else SSLError(TOKEN))
    if type(failure) is int:
        error.body = TOKEN.encode()
    result, _, _, _ = execute(monkeypatch, tmp_path, kubeconfig, bodies(), failure=error)
    assert result.status == 'FAIL' and 'OBSERVATION_FAILED' in result.codes


def test_stale_accepted_generation_never_proves(monkeypatch, tmp_path, kubeconfig):
    data = bodies('case-c10-ra-spec-update-generation')
    for condition in data['routeadvertisements']['items'][0]['status']['conditions']:
        if condition['type'] == 'Accepted':
            condition['observedGeneration'] = 0
    result, _, _, _ = execute(monkeypatch, tmp_path, kubeconfig, data)
    assert result.status == 'FAIL' and 'CONVERGENCE_TIMEOUT' in result.codes


def test_overlapping_selectors_are_named_unknown(monkeypatch, tmp_path, kubeconfig):
    data = bodies()
    other = deepcopy(data['routeadvertisements']['items'][0])
    other['metadata']['name'] = 'second'
    other['metadata']['uid'] = '00000000-0000-0000-0000-000000000003'
    data['routeadvertisements']['items'].append(other)
    result, _, _, _ = execute(monkeypatch, tmp_path, kubeconfig, data)
    assert result.status == 'FAIL' and 'EVIDENCE_UNAVAILABLE' in result.codes
    assert 'scope_undetermined' in str(result)
    assert 'selection_ambiguous' in result.summary


def test_generated_reference_must_name_the_selected_object(monkeypatch, tmp_path, kubeconfig):
    data = bodies()
    for obj in data['frrconfigurations']['items']:
        if projection.LABEL in obj['metadata'].get('annotations', {}):
            obj['metadata']['annotations'][projection.LABEL] = 'other/provider-eos/sno'
    result, _, _, _ = execute(monkeypatch, tmp_path, kubeconfig, data)
    assert result.status == 'FAIL' and 'CONVERGENCE_TIMEOUT' in result.codes


def test_running_config_must_match_router_context(monkeypatch, tmp_path, kubeconfig):
    data = bodies()
    data['frrnodestates']['items'][0]['status']['runningConfig'] = (
        'router bgp 64513 vrf other\n neighbor 192.168.126.2 remote-as 64512\n'
        ' address-family ipv4 unicast\n  network 10.128.0.0/23\n')
    result, _, _, _ = execute(monkeypatch, tmp_path, kubeconfig, data)
    assert result.status == 'FAIL' and 'CONVERGENCE_TIMEOUT' in result.codes


def test_parser_refuses_continuation_without_quoting_body():
    data = bodies()['routeadvertisements']
    data['metadata']['continue'] = SECRET
    with pytest.raises(Exception) as error:
        projection.parse(json.dumps({'body': data}), 'routeadvertisements')
    assert SECRET not in str(error.value)


@pytest.mark.parametrize('kind', category.READ_NAMES)
def test_typed_projection_and_fixed_parse_errors(kind):
    data = bodies()[kind]
    value = projection.parse(json.dumps({'body': data, 'date': None}), kind)
    first = next(iter(value['items']))
    fields = {'routeadvertisements': ('accepted', 1), 'frrconfigurations': ('generation', True),
              'frrnodestates': ('reload_ok', 'true'), 'bgpsessionstates': ('state', SECRET),
              'nodes': ('subnets', SECRET)}
    key, wrong = fields[kind]
    value['items'][first][key] = wrong
    with pytest.raises(ValueError):
        projection.validate(value, kind)
    data['items'][0]['metadata']['resourceVersion'] = SECRET
    with pytest.raises(Exception) as error:
        projection.parse(json.dumps({'body': data}), kind)
    assert str(error.value) == 'cluster_projection_failed: invalid or incomplete API object'


@pytest.mark.parametrize('change', ['conversion', 'reload', 'network', 'remote_as', 'generated_prefix', 'generated_peer', 'generated_asn'])
def test_realization_requires_each_component(monkeypatch, tmp_path, kubeconfig, change):
    data = bodies()
    state = data['frrnodestates']['items'][0]['status']
    if change in {'conversion', 'reload'}:
        state['lastConversionResult' if change == 'conversion' else 'lastReloadResult'] = SECRET
    elif change == 'network':
        state['runningConfig'] = state['runningConfig'].replace('network 10.128.0.0/23', 'network 10.250.0.0/23')
    elif change == 'remote_as':
        state['runningConfig'] = state['runningConfig'].replace('remote-as 64512', 'remote-as 64599')
    else:
        for obj in data['frrconfigurations']['items']:
            if projection.LABEL not in obj['metadata'].get('annotations', {}):
                continue
            router = obj['spec']['bgp']['routers'][0]
            if change == 'generated_prefix':
                router['prefixes'] = []
            elif change == 'generated_peer':
                router['neighbors'][0]['address'] = '192.0.2.42'
            else:
                router['neighbors'][0]['asn'] = 64599
    result, _, _, _ = execute(monkeypatch, tmp_path, kubeconfig, data)
    assert result.status == 'FAIL' and 'CONVERGENCE_TIMEOUT' in result.codes


@pytest.mark.parametrize('selector,labels,expected', [
    ({}, {}, True), ({'matchLabels': {'role': 'worker'}}, {'role': 'worker'}, True),
    ({'matchLabels': {'role': 'worker'}}, {}, False),
    ({'matchExpressions': [{'key': 'role', 'operator': 'In', 'values': ['worker']}]}, {}, False),
    ({'matchExpressions': [{'key': 'role', 'operator': 'NotIn', 'values': ['worker']}]}, {}, True),
    ({'matchExpressions': [{'key': 'role', 'operator': 'NotIn', 'values': ['worker']}]}, {'role': 'worker'}, False),
    ({'matchExpressions': [{'key': 'role', 'operator': 'Exists'}]}, {}, False),
    ({'matchExpressions': [{'key': 'role', 'operator': 'DoesNotExist'}]}, {'role': 'worker'}, False),
])
def test_selector_semantics(selector, labels, expected):
    assert category.selects(projection.selector(selector), labels) is expected


@pytest.mark.parametrize('part', ['key', 'value'])
def test_long_selector_text_through_publish(monkeypatch, tmp_path, kubeconfig, part):
    data = bodies()
    key, value = ('a' * 40, 'worker') if part == 'key' else ('role', 'a' * 40)
    data['routeadvertisements']['items'][0]['spec']['frrConfigurationSelector'] = {'matchLabels': {key: value}}
    provider = next(obj for obj in data['frrconfigurations']['items'] if obj['metadata']['name'] == 'provider-eos')
    provider['metadata'].setdefault('labels', {})[key] = value
    result, _, _, _ = execute(monkeypatch, tmp_path, kubeconfig, data)
    assert result.status == 'PASS', result.summary


def test_long_selector_suffix_difference_is_not_lost(monkeypatch, tmp_path, kubeconfig):
    data = bodies()
    data['routeadvertisements']['items'][0]['spec']['frrConfigurationSelector'] = {'matchLabels': {'role': 'a' * 40}}
    provider = next(obj for obj in data['frrconfigurations']['items'] if obj['metadata']['name'] == 'provider-eos')
    provider['metadata'].setdefault('labels', {})['role'] = 'a' * 40
    plan = plan_for(data)
    data['routeadvertisements']['items'][0]['spec']['frrConfigurationSelector']['matchLabels']['role'] = 'a' * 39 + 'b'
    result, _, _, _ = execute(monkeypatch, tmp_path, kubeconfig, data, plan=plan)
    assert result.status == 'FAIL' and 'STATE_MISMATCH' in result.codes
