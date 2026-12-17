"""Recorded API objects through observation, publication, and anchored enforcement."""
import json
from collections import defaultdict
from copy import deepcopy
from dataclasses import replace
from functools import partial
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import urlsplit

import pytest
from ansible.errors import AnsibleError
from ansible_collections.converg.verify.plugins.action import decide as decide_action
from ansible_collections.converg.verify.plugins.action import observe as observe_action
from ansible_collections.converg.verify.plugins.plugin_utils import baseline as baseline_record
from ansible_collections.converg.verify.plugins.plugin_utils import (
    deciding,
    engine,
    observing,
    planning,
    spool,
    verdict,
)
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import api_reader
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
API_READER = api_reader.Reader
NOTICE = "OpenShift route checks cover the cluster only. Converg did not check this route on the external router."


@pytest.fixture
def kubeconfig(tmp_path):
    return reader_config.__wrapped__(tmp_path)


def bodies(name='baseline'):
    return json.loads((FIXTURES / (name + '.json')).read_text())


def decoded_values(data):
    """The projected read values the decoder receives for one round of recorded bodies."""
    return {'advertisement.' + kind: projection.parse(json.dumps({'body': data[kind], 'date': None}), kind)
            for kind in category.READ_NAMES}


def plan_for(data, name=None):
    ra = next(item for item in data['routeadvertisements']['items'] if name in (None, item['metadata']['name']))
    parsed = projection.ra(ra)
    spec = parsed['spec']
    values = {'present': True, 'uid': parsed['uid'], 'generation': parsed['generation'],
              'record_kind': 'routeadvertisements', 'advertisements': frozenset(spec['advertisements']),
              'network_selectors': spec['networkSelectors'], 'frr_configuration_selector': spec['frrConfigurationSelector'],
              'node_selector': spec['nodeSelector']}
    subject = category.c.SubjectKey('sno', category.CELL, ra['metadata']['name'])
    intent = engine.assert_named(category.CATEGORY, binding.BINDING, subject, values, state='replaced')
    return sealed_plan([intent])


def sealed_plan(intents):
    reads = [ReadInstance.create('sno', 'openshift', read.read_id, read.cell, {}, read.command)
             for read in (openshift.IDENTITY, *binding.READS)]
    obligations = [replace(item, reads=tuple(r.read for r in reads), required_samples=3)
                   for item in category.omega(intents)]
    return planning.Plan(devices=['sno'], packs={'sno': 'openshift'}, reads=reads, obligations=obligations,
        intents=list(intents), sampling_policy=planning.SamplingPolicy(initial_delay=0, interval=0, deadline=0.2,
            acquisition_budget=0.2, overall_horizon=1, read_timeout=0.1),
        preservation={'enabled': False, 'started_monotonic': None, 'excluded': {}})


def collect_baseline(monkeypatch, kubeconfig, data, clock):
    """The converg.verify.baseline document for sno, read from recorded bodies before the change."""
    paths = dict(zip(binding.PATHS, category.READ_NAMES))

    def http(self, method, url, **kwargs):
        path = urlsplit(url).path
        clock.value += 0.005
        assert method == 'GET'
        if path == '/api/v1/namespaces/kube-system':
            body = deepcopy(data['identity_namespace'])
        elif path == '/apis/config.openshift.io/v1/clusterversions/version':
            body = deepcopy(data['identity_version'])
        else:
            body = deepcopy(data[paths[path]])
        return SimpleNamespace(data=json.dumps(body).encode(), getheader=lambda name: 'Wed, 07 Oct 2026 00:00:00 GMT',
                               release_conn=lambda: None)

    monkeypatch.setattr(RESTClientObject, 'request', http)
    return baseline_record.collect('sno', 'openshift', API_READER(kubeconfig, now=lambda: clock.value),
                                   now=lambda: clock.value)


def execute(monkeypatch, tmp_path, kubeconfig, data, *, plan=None, failure=None, change=None, tamper=None,
            outcome=None, baseline=None, before_observe=None, after_observe=None, mode='enforce'):
    """Observe, decide and enforce one sealed plan; ``baseline`` is the cluster read before the change."""
    plan = plan or plan_for(data)
    paths = dict(zip(binding.PATHS, category.READ_NAMES))
    calls = []
    round_number = -1
    clock = SimpleNamespace(value=1000.0)
    monkeypatch.setattr(api_reader, 'Reader', partial(API_READER, now=lambda: clock.value))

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

    captured = spool.read_tasks(spool.current_run()) if plan.proof and spool.current_run() else []
    spool.close_run()
    spool.clear_capture_failure()
    run = spool.open_run(base_dir=tmp_path / 'spool')
    try:
        for record in captured:
            spool.append_task(run, record)
        spool.seal_run(run)
        document = None
        if baseline is not None:
            document = collect_baseline(monkeypatch, kubeconfig, baseline, clock)
            spool.write_document(run, baseline_record.document_name('sno'), document)
            ended = max(item['rounds'][0]['timing']['read_ended_monotonic']
                        for item in document['observations'] if item['rounds'])
            plan.preservation['started_monotonic'] = ended + 0.001
            plan.baseline = baseline_record.seal([document], plan.devices, plan.preservation['started_monotonic'])
            assert 'rejected' not in plan.baseline['sno'], plan.baseline
            clock.value += 0.01
        monkeypatch.setattr(RESTClientObject, 'request', http)
        plan.run_id, plan.observation_started_at = run.token, clock.value
        sealed = {**plan.to_dict(), 'digest': plan.digest()}
        spool.write_document(run, 'plan', sealed)
        anchor_run(run)
        if before_observe is not None:
            before_observe(run)
        observer = action(observe_action, monkeypatch)
        observer._task.delegate_to = 'sno'
        observer._connection = SimpleNamespace()
        observed = observer.run(task_vars={'hostvars': {'sno': kubeconfig}})
        if after_observe is not None:
            after_observe(run)
        anchor_run(run)
        fragment = spool.read_anchored(run, observing.observation_document_name('sno'))
        assert SECRET not in json.dumps(fragment) and TOKEN not in json.dumps(fragment)
        result = deciding.reconcile(sealed, [fragment], baseline=None if document is None else [document])
        published = action(decide_action, monkeypatch).run()
        if outcome is not None:
            outcome['published'] = published['converg_result']
            outcome['rounds'] = observed['converg_rounds']
        anchor_run(run)
        error = None
        if tamper is not None:
            tamper(run)
        try:
            enforced = action(enforce_action, monkeypatch, args={'mode': mode}).run()
        except AnsibleError as exc:
            error = str(exc)
            enforced = None
        surfaces = [json.dumps(sealed), json.dumps(fragment), result.summary, str(observed), str(published), str(enforced), str(error)]
        for root in (run.path, tmp_path / 'artifacts'):
            surfaces.extend(path.read_text() for path in root.rglob('*') if path.is_file())
        assert all(SECRET not in surface and TOKEN not in surface for surface in surfaces)
        if outcome is not None:
            outcome['error'] = error
        if tamper is None:
            assert (enforced is not None) == (mode == 'audit' or result.status == 'PASS'), error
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
    outcome = {}
    result, _, _, _ = execute(monkeypatch, tmp_path, kubeconfig, bodies(name), outcome=outcome)
    assert result.status == expected, result.summary
    assert result.summary.count(NOTICE) == 1
    assert outcome['published']['summary'] == result.summary
    assert 'OpenShift RouteAdvertisements' in outcome['published']['scope']['intent']['domain']
    if expected == 'FAIL':
        assert 'CONVERGENCE_TIMEOUT' in result.codes
        assert NOTICE in outcome['error']


def test_openshift_scope_audit_retains_failure(monkeypatch, tmp_path, kubeconfig):
    outcome = {}
    result, _, _, _ = execute(monkeypatch, tmp_path, kubeconfig,
                              bodies('case-c1-ra-selects-no-frrconfiguration'), mode='audit', outcome=outcome)
    assert result.status == 'FAIL' and outcome['error'] is None
    assert NOTICE in outcome['published']['summary']


@pytest.mark.parametrize('edit', ['remove', 'mislead', 'wrong-kind'])
def test_openshift_scope_enforcement(monkeypatch, tmp_path, kubeconfig, edit):
    outcome = {}

    def tamper(run):
        record = spool.read_document(run, 'verdict')
        if edit == 'wrong-kind':
            intent = record['scope']['intent']
            intent['domains'][0]['kind'] = category.RECEIVED
            intent['domain'] = verdict.render_domains(intent['domains'])
            record['summary'] = verdict.bounded_summary(record['summary'].split('; scope: ')[0],
                                                        record['scope'], record['preservation'])
        else:
            replacement = '' if edit == 'remove' else 'The external router installed the route.'
            record['summary'] = record['summary'].replace(NOTICE, replacement)
        (run.path / 'verdict.json').write_text(json.dumps(record))
        # Re-anchor just the test fixture to exercise the independent plan check.
        anchor_run(run)

    execute(monkeypatch, tmp_path, kubeconfig, bodies(), tamper=tamper, outcome=outcome)
    expected = 'domains differ from the sealed plan' if edit == 'wrong-kind' else 'summary must display'
    assert expected in str(outcome['error'])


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
    assert NOTICE in result.summary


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


def overlapping(generated_for_second):
    """The baseline with a second RouteAdvertisements selecting the same triple."""
    data = bodies()
    other = deepcopy(data['routeadvertisements']['items'][0])
    other['metadata']['name'] = 'second'
    other['metadata']['uid'] = '00000000-0000-0000-0000-000000000003'
    data['routeadvertisements']['items'].append(other)
    if generated_for_second:
        original = next(obj for obj in data['frrconfigurations']['items'] if projection.LABEL in obj['metadata'].get('labels', {}))
        copy = deepcopy(original)
        copy['metadata'].update(name='ovnk-generated-second', uid='00000000-0000-0000-0000-000000000004')
        copy['metadata']['labels'][projection.LABEL] = 'second'
        copy['metadata']['annotations'][projection.LABEL] = 'second/provider-eos/sno'
        data['frrconfigurations']['items'].append(copy)
    return data


def test_overlapping_selectors_judge_the_named_owner(monkeypatch, tmp_path, kubeconfig):
    """Another owner of the same triple without its own generated object does not change this one."""
    result, _, _, _ = execute(monkeypatch, tmp_path, kubeconfig, overlapping(False))
    assert result.status == 'PASS', result.summary


@pytest.mark.parametrize('name', ['default', 'second'])
def test_two_owners_of_one_triple_both_pass(monkeypatch, tmp_path, kubeconfig, name):
    data = overlapping(True)
    result, _, _, _ = execute(monkeypatch, tmp_path, kubeconfig, data, plan=plan_for(data, name))
    assert result.status == 'PASS', result.summary


@pytest.mark.parametrize('name,expected', [('default', 'PASS'), ('second', 'FAIL')])
def test_owner_without_its_generated_object_fails_alone(monkeypatch, tmp_path, kubeconfig, name, expected):
    data = overlapping(False)
    result, _, _, _ = execute(monkeypatch, tmp_path, kubeconfig, data, plan=plan_for(data, name))
    assert result.status == expected, result.summary
    if expected == 'FAIL':
        assert result.codes == ['CONVERGENCE_TIMEOUT'], result.summary
        detail = result.findings[0].detail
        assert 'the selected prefix and neighbor are not' in detail and '10.128.0.0/23 from' in detail, detail


def test_unselected_triple_is_outside_the_owner_scope(monkeypatch, tmp_path, kubeconfig):
    """The triple exists but this object selects it through no configuration: nothing is in scope."""
    result, _, _, _ = execute(monkeypatch, tmp_path, kubeconfig, bodies('case-c1-ra-selects-no-frrconfiguration'))
    assert result.status == 'FAIL' and result.codes == ['CONVERGENCE_TIMEOUT'], result.summary
    detail = ' '.join(finding.detail for finding in result.findings)
    assert 'RouteAdvertisements selects no node, neighbor and prefix' in detail, detail
    assert 'value_differs' not in detail, detail


def test_owner_lists_on_the_triple():
    family = category.decode('sno', decoded_values(overlapping(True)), category.CELL, unreadable={})
    triple = next(fact for fact in family.records if fact.values['record_kind'] == 'advertisement')
    for field in ('selecting_owners', 'generated_owners', 'realized_owners'):
        assert list(triple.values[field]) == ['default', 'second']
    assert triple.values['selected'] is True and triple.values['generated'] is True
    family = category.decode('sno', decoded_values(overlapping(False)), category.CELL, unreadable={})
    triple = next(fact for fact in family.records if fact.values['record_kind'] == 'advertisement')
    assert list(triple.values['selecting_owners']) == ['default', 'second']
    assert list(triple.values['generated_owners']) == ['default'] == list(triple.values['realized_owners'])


def test_disagreeing_configurations_name_their_fields():
    """Two user configurations produce one triple; what they disagree on is unreadable, not conjoined."""
    data = bodies()
    provider = next(obj for obj in data['frrconfigurations']['items'] if obj['metadata']['name'] == 'provider-eos')
    other = deepcopy(provider)
    other['metadata'].update(name='provider-other', uid='00000000-0000-0000-0000-000000000005')
    other['spec']['bgp']['routers'][0]['neighbors'][0]['asn'] = 64599
    data['frrconfigurations']['items'].append(other)
    family = category.decode('sno', decoded_values(data), category.CELL, unreadable={})
    triple = next(fact for fact in family.records if fact.values['record_kind'] == 'advertisement')
    assert triple.unreadable == {'generated', 'realized', 'remote_as'}
    assert all(triple.reason_for(name) == 'sources_disagree' for name in triple.unreadable)
    assert list(triple.values['selecting_owners']) == ['default']
    assert list(triple.values['generated_owners']) == []


def test_preservation_population_is_the_selected_triples():
    from ansible_collections.converg.verify.plugins.plugin_utils import preservation
    from ansible_collections.converg.verify.plugins.plugin_utils.contract import RowStatus

    spec = category.CATEGORY.preservation
    family = category.decode('sno', decoded_values(bodies()), category.CELL, unreadable={})
    status = {fact.values['record_kind']: preservation._population_status(spec, fact) for fact in family.records}
    assert status == {'advertisement': RowStatus.PROVEN, 'routeadvertisements': RowStatus.REFUTED,
                      'frrconfiguration': RowStatus.REFUTED}
    data = bodies('case-c1-ra-selects-no-frrconfiguration')
    family = category.decode('sno', decoded_values(data), category.CELL, unreadable={})
    unselected = [fact for fact in family.records if fact.values['record_kind'] == 'advertisement']
    assert unselected and all(preservation._population_status(spec, fact) is RowStatus.REFUTED for fact in unselected)
    assert 'selected' in preservation.evidence_fields(category.CATEGORY)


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


def absent_task():
    """K-abs is not captured. Synthetic: the recorded T03 delete run for real.

    T03 is a recorded `state: absent` task with an inline definition, run in check mode, whose
    result is the v1 Status the API returns for a delete. Only its check-mode flag is cleared.
    """
    records = json.loads((FIXTURES / 'intake-01-k8s-definition.json').read_text())
    record = deepcopy(next(item for item in records if item['task_name'].startswith('T03 ')))
    record['task_check_mode'] = False
    record['task_name'] = 'K-abs synthetic RouteAdvertisements absent'
    return record


def withdrawal_plan(record=None):
    """The withdrawal the absent intake path seals for the recorded RouteAdvertisements 'default'."""
    from ansible_collections.converg.verify.plugins.plugin_utils import adapters

    record = record or absent_task()
    adapter = adapters.for_action(record['action'])
    fields = adapter.extract(record['payload']['invocation']['module_args'], record['payload'])
    return sealed_plan(adapter.withdrawal('sno', fields, binding.BINDING))


def remaining_second():
    """The baseline cluster after deleting 'default' while 'second', with the same selectors, remains."""
    data = bodies()
    remaining = data['routeadvertisements']['items'][0]
    remaining['metadata'].update(name='second', uid='00000000-0000-0000-0000-000000000003')
    generated = next(obj for obj in data['frrconfigurations']['items'] if projection.LABEL in obj['metadata'].get('labels', {}))
    generated['metadata']['labels'][projection.LABEL] = 'second'
    generated['metadata']['annotations'][projection.LABEL] = 'second/provider-eos/sno'
    return data


def withdrawn_details(result):
    return ' '.join(finding.detail for finding in result.findings)


def test_withdrawn_after_delete_passes(monkeypatch, tmp_path, kubeconfig):
    plan = withdrawal_plan()
    assert [item.kind for item in plan.obligations] == ['advertisement.withdrawn']
    result, _, _, _ = execute(monkeypatch, tmp_path, kubeconfig, bodies('lifecycle-a-after-delete'), plan=plan)
    assert result.status == 'PASS', result.summary
    assert 'checks for any selections unique to the deleted' in result.scope['intent']['domain']
    assert NOTICE in result.summary
    details = withdrawn_details(result)
    assert 'absent from the enumerating read' in details
    assert 'no RouteAdvertisements of this name exists' in details
    assert '10.128.0.0/23 from 192.168.126.10 to 192.168.126.2: holds' in details
    # Without a read before the change, the definition scoped the claim and the finding says so.
    assert ("scoped by the task's definition: no complete read of sno before the change was taken; a definition "
            "that differed from the object on the cluster would scope this claim wrongly; add "
            "converg.verify.baseline before the change; 10.128.0.0/23 from") in details


def test_withdrawn_lagging_node_state_times_out(monkeypatch, tmp_path, kubeconfig):
    result, _, _, _ = execute(monkeypatch, tmp_path, kubeconfig, bodies('lifecycle-a-nodestate-lagging'),
                              plan=withdrawal_plan())
    assert result.status == 'FAIL' and result.codes == ['CONVERGENCE_TIMEOUT'], result.summary
    assert 'only the deleted object selected is still realized' in result.summary


def test_withdrawn_lag_then_three_fresh_rounds_pass(monkeypatch, tmp_path, kubeconfig):
    lagging = bodies('lifecycle-a-nodestate-lagging')

    def change(path, body, round_number):
        if round_number == 0 and path == binding.PATHS[2]:
            body['items'] = deepcopy(lagging['frrnodestates']['items'])

    result, calls, _, _ = execute(monkeypatch, tmp_path, kubeconfig, bodies('lifecycle-a-after-delete'),
                                  plan=withdrawal_plan(), change=change)
    assert result.status == 'PASS', result.summary
    assert sum(path == '/api/v1/namespaces/kube-system' for path, _, _ in calls) >= 4


def test_withdrawn_generated_object_naming_the_deleted_owner_fails(monkeypatch, tmp_path, kubeconfig):
    result, _, _, _ = execute(monkeypatch, tmp_path, kubeconfig, bodies('lifecycle-a-generated-remaining'),
                              plan=withdrawal_plan())
    assert result.status == 'FAIL' and 'STATE_MISMATCH' in result.codes, result.summary
    assert 'only the deleted object selected is still generated' in result.summary


def test_withdrawn_while_another_owner_selects_everything_passes_empty(monkeypatch, tmp_path, kubeconfig):
    result, _, _, _ = execute(monkeypatch, tmp_path, kubeconfig, remaining_second(), plan=withdrawal_plan())
    assert result.status == 'PASS', result.summary
    assert 'checks for any selections unique to the deleted' in result.scope['intent']['domain']
    assert NOTICE in result.summary
    assert 'every combination the deleted object selected is still selected by another RouteAdvertisements' in (
        withdrawn_details(result))


def test_withdrawn_object_still_present_is_refuted(monkeypatch, tmp_path, kubeconfig):
    data = bodies()
    data['routeadvertisements']['items'][0]['metadata']['uid'] = '311a2bd4-9caf-40d8-b8d5-43133bdc585c'
    result, _, _, _ = execute(monkeypatch, tmp_path, kubeconfig, data, plan=withdrawal_plan())
    assert result.status == 'FAIL' and 'STATE_MISMATCH' in result.codes, result.summary
    assert 'INTEGRITY_FAILED' not in result.codes
    assert 'RouteAdvertisements default is still configured; observed present: true' in result.summary


def test_withdrawn_name_reused_by_another_object_is_integrity_failure(monkeypatch, tmp_path, kubeconfig):
    result, _, _, _ = execute(monkeypatch, tmp_path, kubeconfig, bodies(), plan=withdrawal_plan())
    assert result.status == 'FAIL' and 'INTEGRITY_FAILED' in result.codes, result.summary
    assert 'not the object the task deleted' in result.summary


def test_withdrawn_selection_edit_is_integrity_failure(monkeypatch, tmp_path, kubeconfig):
    outcome = {}

    def tamper(run):
        stored = spool.read_document(run, 'plan')
        rows = stored['obligations'][0]['rows']
        row = next(row for row in rows if row.get('scope', {}).get('selection'))
        entry = next(entry for entry in row['scope']['selection']['entries'] if entry['kind'] == 'scalar')
        entry['value'] = 'other'
        (run.path / 'plan.json').write_text(json.dumps(stored))

    result, _, _, _ = execute(monkeypatch, tmp_path, kubeconfig, bodies('lifecycle-a-after-delete'),
                              plan=withdrawal_plan(), tamper=tamper, outcome=outcome)
    assert result.status == 'PASS', result.summary
    assert 'INTEGRITY_FAILED' in outcome['error']


def test_withdrawn_truncated_list_never_proves(monkeypatch, tmp_path, kubeconfig):
    data = bodies('lifecycle-a-after-delete')
    data['nodes'].setdefault('metadata', {})['continue'] = SECRET
    result, _, _, _ = execute(monkeypatch, tmp_path, kubeconfig, data, plan=withdrawal_plan())
    assert result.status == 'FAIL' and 'OBSERVATION_FAILED' in result.codes


def test_withdrawn_disagreeing_configurations_stay_unknown(monkeypatch, tmp_path, kubeconfig):
    data = bodies('lifecycle-a-nodestate-lagging')
    provider = data['frrconfigurations']['items'][0]
    other = deepcopy(provider)
    other['metadata'].update(name='provider-other', uid='00000000-0000-0000-0000-000000000005')
    other['spec']['bgp']['routers'][0]['neighbors'][0]['asn'] = 64599
    data['frrconfigurations']['items'].append(other)
    result, _, _, _ = execute(monkeypatch, tmp_path, kubeconfig, data, plan=withdrawal_plan())
    assert result.status == 'FAIL' and result.codes == ['EVIDENCE_UNAVAILABLE'], result.summary
    assert 'sources_disagree' in result.summary


def withdrawn_scope(record=None):
    plan = withdrawal_plan(record)
    return next(row.scope for row in plan.obligations[0].rows if getattr(row, 'scope', None) and row.scope.selection)


@pytest.mark.parametrize('change,selected', [
    (None, True),
    (lambda spec: spec.update(nodeSelector={'matchLabels': {'role': 'edge'}}), False),
    (lambda spec: spec.update(frrConfigurationSelector={'matchLabels': {'role': 'edge'}}), False),
    (lambda spec: spec.update(advertisements=['EgressIP']), False),
    (lambda spec: spec.update(networkSelectors=[]), False),
    (lambda spec: spec.update(nodeSelector={'matchExpressions': [
        {'key': 'node-role.kubernetes.io/worker', 'operator': 'Exists'}]}), True),
])
def test_withdrawn_selection_follows_the_sealed_selectors(change, selected):
    record = absent_task()
    if change is not None:
        for args in (record['args'], record['payload']['invocation']['module_args']):
            for name in ('definition', 'resource_definition'):
                if name in args:
                    change(args[name]['spec'])
    scope = withdrawn_scope(record)
    family = category.decode('sno', decoded_values(bodies('lifecycle-a-after-delete')), category.CELL, unreadable={})
    chosen = category.select_scope(scope.selection, family).records
    assert [fact.subject.key for fact in chosen] == (['10.128.0.0/23 from 192.168.126.10 to 192.168.126.2'] if selected else [])


def test_withdrawn_selection_excludes_triples_another_owner_selects():
    scope = withdrawn_scope()
    family = category.decode('sno', decoded_values(remaining_second()), category.CELL, unreadable={})
    assert category.select_scope(scope.selection, family).records == ()


@pytest.mark.parametrize('field', ['node_labels', 'config_labels', 'network_selection_type', 'selecting_owners', '*'])
def test_withdrawn_selection_unreadable_placement_is_undetermined(field):
    from ansible_collections.converg.verify.plugins.plugin_utils import engine
    from ansible_collections.converg.verify.plugins.plugin_utils.contract import RowStatus

    scope = withdrawn_scope()
    family = category.decode('sno', decoded_values(bodies('lifecycle-a-after-delete')), category.CELL, unreadable={})
    records = tuple(replace(fact, unreadable=frozenset({field}), unreadable_reasons={field: 'unknown_word'})
                    if fact.values['record_kind'] == 'advertisement' else fact for fact in family.records)
    family = replace(family, records=records)
    outcome = category.select_scope(scope.selection, family)
    assert outcome.status is RowStatus.UNKNOWN and outcome.reason == 'scope_undetermined'
    assert 'unknown_word' in outcome.detail
    row = next(row for row in withdrawal_plan().obligations[0].rows if getattr(row, 'scope', None) and row.scope.selection)
    assert engine.evaluate_set_row(row, family).status is not RowStatus.PROVEN


def test_withdrawn_rows_cover_only_what_the_deleted_object_selected(monkeypatch, tmp_path, kubeconfig):
    """A stale generated object for a node the deleted object never selected is outside this claim."""
    record = absent_task()
    for args in (record['args'], record['payload']['invocation']['module_args']):
        for name in ('definition', 'resource_definition'):
            if name in args:
                args[name]['spec']['nodeSelector'] = {'matchLabels': {'role': 'edge'}}
    result, _, _, _ = execute(monkeypatch, tmp_path, kubeconfig, bodies('lifecycle-a-generated-remaining'),
                              plan=withdrawal_plan(record))
    assert result.status == 'PASS', result.summary
    assert 'every combination the deleted object selected is still selected' in withdrawn_details(result)


def test_configuration_value_refuses_entries_it_would_not_produce():
    value = {'node_selector': {'matchLabels': {'a' * 40: 'b'}, 'matchExpressions': []}, 'target_vrf': 'default'}
    entries = category.configuration_entries(value)
    assert category.configuration_value(entries) == value
    damaged = deepcopy(entries)
    damaged[0]['keys'].append('extra')
    with pytest.raises(ValueError):
        category.configuration_value(damaged)


def test_withdrawal_needs_the_uid_or_all_four_selectors():
    subject = category.c.SubjectKey('sno', category.CELL, 'default')

    def deleted(**context):
        return engine.assert_named(category.CATEGORY, binding.BINDING, subject, {'present': True}, state='deleted',
                                   context={'record_kind': 'routeadvertisements', **context})

    with pytest.raises(ValueError, match="needs the deleted object's uid or selectors"):
        list(category.omega([deleted()]))
    with pytest.raises(ValueError, match='all four selectors or none'):
        list(category.omega([deleted(node_selector={'matchLabels': {}, 'matchExpressions': []})]))
    [item] = category.omega([deleted(uid='311a2bd4-9caf-40d8-b8d5-43133bdc585c')])
    assert set(item.expected) == {'uid'}


def baseline_family(uid='311a2bd4-9caf-40d8-b8d5-43133bdc585c', **spec):
    """The committed baseline decoded; 'default' patched to carry K-abs's uid when ``uid`` is given."""
    data = bodies()
    if uid is not None:
        data['routeadvertisements']['items'][0]['metadata']['uid'] = uid
    data['routeadvertisements']['items'][0]['spec'].update(spec)
    return category.decode('sno', decoded_values(data), category.CELL, unreadable={})


@pytest.mark.parametrize('field', ['configuration', 'target_vrf', '*'])
def test_unreadable_baseline_object_never_falls_back_to_the_definition(field):
    from ansible_collections.converg.verify.plugins.plugin_utils.contract import RowStatus

    scope = withdrawn_scope()
    family = category.decode('sno', decoded_values(bodies('lifecycle-a-generated-remaining')), category.CELL,
                             unreadable={})
    before = baseline_family()
    records = tuple(replace(fact, unreadable=frozenset({field}), unreadable_reasons={field: 'unknown_word'})
                    if fact.values['record_kind'] == 'routeadvertisements' else fact for fact in before.records)
    before = replace(before, records=records)
    outcome = category.select_scope(scope.selection, family, baseline=before)
    assert outcome.status is RowStatus.UNKNOWN and outcome.reason == 'scope_undetermined'
    assert outcome.detail == 'the read of sno before the change cannot place the deleted object (unknown_word)'
    index = SimpleNamespace(baseline_family=lambda device, name, cell: before)
    row = next(row for row in withdrawal_plan().obligations[0].rows if getattr(row, 'scope', None) and row.scope.selection)
    assert engine.evaluate_set_row(row, family, index).reason == 'scope_undetermined'
    readable = SimpleNamespace(baseline_family=lambda device, name, cell: baseline_family())
    outcome = engine.evaluate_set_row(row, family, readable)
    assert outcome.status is RowStatus.REFUTED
    assert outcome.detail.startswith("scoped by the object's own selectors read before the change")


def test_baseline_scope_matches_by_uid_and_reads_its_target_vrf():
    scope = withdrawn_scope()
    family = category.decode('sno', decoded_values(bodies('lifecycle-a-generated-remaining')), category.CELL,
                             unreadable={})
    keys = ['10.128.0.0/23 from 192.168.126.10 to 192.168.126.2']
    chosen = category.select_scope(scope.selection, family, baseline=baseline_family())
    assert [fact.subject.key for fact in chosen.records] == keys
    assert chosen.detail == "scoped by the object's own selectors read before the change (its uid begins 311a2bd4)"
    chosen = category.select_scope(scope.selection, family, baseline=baseline_family(targetVRF='red'))
    assert chosen.records == () and chosen.detail.startswith("scoped by the object's own selectors")
    chosen = category.select_scope(scope.selection, family, baseline=baseline_family(uid=None))
    assert chosen.detail.startswith("scoped by the task's definition: the read of sno before the change holds no")
    stale = withdrawn_scope(stale_record(['edge']))
    assert category.select_scope(stale.selection, family).records == ()
    assert [fact.subject.key for fact in category.select_scope(stale.selection, family,
                                                               baseline=baseline_family()).records] == keys


def stale_record(hostnames):
    record = absent_task()
    for args in (record['args'], record['payload']['invocation']['module_args']):
        for name in ('definition', 'resource_definition'):
            if name in args:
                args[name]['spec']['nodeSelector'] = {'matchExpressions': [
                    {'key': 'kubernetes.io/hostname', 'operator': 'In', 'values': list(hostnames)}]}
    return record


def fake_index(family, before=None):
    """One retained round of a family, for judging a claim's licence without observing."""
    entry = SimpleNamespace(family=family, error=None)
    return SimpleNamespace(records_for=lambda obligation: [SimpleNamespace(error=None)],
                           history=lambda obligation: (entry,),
                           read_for=lambda obligation, ref: SimpleNamespace(enumerates=True),
                           reads=defaultdict(lambda: SimpleNamespace(read_id='cluster.read')),
                           baseline_family=lambda device, name, cell: before,
                           unreadable_detail=lambda subject: '')


@pytest.mark.parametrize('field', ['node_labels', 'config_labels', 'network_selection_type', 'selecting_owners'])
def test_unreadable_placement_is_not_terminal(field):
    """A placement field a later read can supply keeps the claim sampling."""
    from ansible_collections.converg.verify.plugins.plugin_utils import verdict

    family = category.decode('sno', decoded_values(bodies('lifecycle-a-after-delete')), category.CELL, unreadable={})
    records = tuple(replace(fact, unreadable=frozenset({field}), unreadable_reasons={field: 'unknown_word'})
                    if fact.values['record_kind'] == 'advertisement' else fact for fact in family.records)
    family = replace(family, records=records)
    obligation = withdrawal_plan().obligations[0]
    outcome = category.select_scope(withdrawn_scope().selection, family)
    assert outcome.reason == 'scope_undetermined' and outcome.terminal is False
    licence = verdict.licence_for(obligation, fake_index(family), planning.SamplingPolicy())
    assert 'EVIDENCE_UNAVAILABLE' in licence.failures and not licence.terminal and not licence.settled
