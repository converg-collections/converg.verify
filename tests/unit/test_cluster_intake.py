"""Recorded Kubernetes task results through the real capture and classification path."""
import json
from copy import deepcopy
from pathlib import Path

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import (
    adapters,
    adapting,
    classify,
    planning,
    spool,
)
from ansible_collections.converg.verify.plugins.plugin_utils.bindings.k8s_intake import WITHHELD
from test_capture import callback as capture_callback
from test_capture import make_result
from test_cluster_advertisement import SECRET, absent_task, bodies, execute, plan_for
from test_cluster_reader import TOKEN
from test_cluster_reader import kubeconfig as reader_config

FIXTURES = Path(__file__).parent / 'fixtures' / 'cluster'
HOSTS = {'sno': 'openshift'}


@pytest.fixture
def callback(tmp_path, monkeypatch):
    yield from capture_callback.__wrapped__(tmp_path, monkeypatch)


@pytest.fixture
def kubeconfig(tmp_path):
    return reader_config.__wrapped__(tmp_path)


def send(callback, record):
    result = make_result(record['action'], 'sno', {}, check_mode=record['task_check_mode'],
                         no_log=record['task_no_log'], payload_updates=record['payload'])
    result.task.args = record['args']
    result.task.name = record['task_name']
    result.task.resolved_action = record['resolved_action']
    result.task._uuid = record['task_name']
    result.task.loop = ['recorded files'] if record['task_name'].startswith('M11 ') else None
    callback.v2_playbook_on_task_start(result.task, False)
    hook = record['hook']
    callback._record(result, failed=hook in {'failed', 'item_failed'}, skipped=hook == 'skipped',
                     is_item=hook.startswith('item_'))


EXPECTED = {
    'T01': 'supported_config', 'T02': 'supported_config', 'T03': 'check_mode_config',
    'T04': 'unsupported', 'T05': 'check_mode_config', 'T06': 'supported_config',
    'T07': 'unsupported', 'T08a': 'automation_failed', 'T08b': 'automation_failed',
    'T08c': 'check_mode_config', 'T08d': 'supported_config', 'T09': 'automation_failed', 'T10': 'read_only',
    **{f'M{i:02}': 'supported_config' for i in range(1, 14)},
    'M08': 'unsupported', 'M09': 'skipped', 'M13': 'automation_failed',
}


@pytest.mark.parametrize('filename', ['intake-01-k8s-definition.json', 'intake-02-other-methods.json'])
def test_recorded_intake_classes(callback, filename):
    records = json.loads((FIXTURES / filename).read_text())
    for record in records:
        send(callback, record)
    assert not callback.capture_failed, callback.capture_error
    captured = spool.read_tasks(spool.current_run())
    assert len(captured) == len(records) - (1 if filename.startswith('intake-02') else 0)
    for record in captured:
        label = record['task_name'].split()[0]
        task = planning.captured_task(record)
        result = classify.classify(task, HOSTS)
        assert result.klass == EXPECTED[label], (label, result, record['fields'].get('invalid'))
        if result.klass == 'supported_config':
            assert any(obj.get('admitted') for obj in record['fields']['objects']), label
        if label == 'T04':
            # Deleted by name only: the API returns a Status with no spec, so nothing scopes a withdrawal.
            assert result.availability_reason == 'arguments_withheld'
        if label == 'T07':
            assert result.availability_reason == 'arguments_withheld'
        if label == 'M10':
            assert record['action'] == 'community.okd.k8s'
            assert record['resolved_action'] == 'kubernetes.core.k8s_info'
    for path in spool.current_run().path.rglob('*'):
        if path.is_file():
            assert TOKEN.encode() not in path.read_bytes()


def test_secret_bundle_inline_credentials_and_definition_alias(callback, kubeconfig, monkeypatch, tmp_path):
    resource = deepcopy(bodies()['routeadvertisements']['items'][0])
    resource['metadata'].setdefault('annotations', {})['private'] = SECRET
    resource['status']['conditions'][0]['message'] = SECRET
    secret = {'apiVersion': 'v1', 'kind': 'Secret', 'metadata': {'name': 'private'}, 'stringData': {'password': SECRET}}
    args = {'state': 'present', 'definition': [resource, secret], 'api_key': TOKEN,
            'kubeconfig': {'users': [{'user': {'token': TOKEN, 'client-key-data': SECRET}}]}}
    returned = deepcopy(resource)
    returned['metadata']['annotations'] = {}
    payload = {'result': {'results': [{'result': returned}, {'result': secret}]},
               'invocation': {'module_args': {**args, 'resource_definition': args['definition']}}}
    send(callback, {'action': 'kubernetes.core.k8s', 'resolved_action': 'kubernetes.core.k8s',
                    'task_name': 'secret bundle', 'task_no_log': False, 'task_check_mode': False,
                    'args': args, 'payload': payload, 'hook': 'ok'})
    records = spool.read_tasks(spool.current_run())
    assert not callback.capture_failed, callback.capture_error
    text = json.dumps(records)
    assert TOKEN not in text and SECRET not in text
    assert records[0]['fields']['target']['kubeconfig'] == WITHHELD
    assert 'resource_definition[0].metadata.annotations' in records[0]['fields']['gaps']
    plan = planning.build_plan(records, {'sno': {'converg_platform': 'openshift', **kubeconfig}},
        preservation_enabled=False, sampling_policy=plan_for(bodies()).sampling_policy)
    assert not plan.problems, plan.problems
    assert len(plan.intents) == 1
    assert any(c['disposition'] == 'unclaimed' for c in plan.coverage)
    result, _, _, _ = execute(monkeypatch, tmp_path, kubeconfig, bodies(), plan=plan)
    assert result.status == 'PASS', result.summary


def test_rebuilt_args_mask_tokens_and_keep_canonical_definition():
    adapter = adapters.for_action('kubernetes.core.k8s')
    assert set(adapter.claimed_fields).isdisjoint({'api_key', 'password', 'client_key', 'client_cert', 'definition'})
    resource = bodies()['routeadvertisements']['items'][0]
    args = {'state': 'present', 'definition': resource, 'api_key': TOKEN,
            'kubeconfig': {'users': [{'user': {'token': SECRET}}]}}
    rebuilt = adapting.task_module_arguments(adapter, args)
    assert rebuilt is not None and rebuilt['api_key'] == WITHHELD
    fields = adapter.extract(rebuilt, {'result': resource})
    assert len(fields['objects']) == 1
    assert TOKEN not in json.dumps(fields) and SECRET not in json.dumps(fields)
    canonical = adapter.extract({'resource_definition': resource, 'state': 'present'})
    assert len(canonical['objects']) == 1


@pytest.mark.parametrize('feature', ['EgressIP', 'network', 'targetVRF'])
def test_unclaimed_features_do_not_create_dependent_assertions(feature):
    from ansible_collections.converg.verify.plugins.plugin_utils.bindings.openshift_advertisement import (
        BINDING,
    )

    resource = bodies()['routeadvertisements']['items'][0]
    if feature == 'EgressIP':
        resource['spec']['advertisements'] = ['PodNetwork', 'EgressIP']
    elif feature == 'network':
        resource['spec']['networkSelectors'].append({'networkSelectionType': 'ClusterUserDefinedNetworks',
                                                    'clusterUserDefinedNetworkSelector': {}})
    else:
        resource['spec']['targetVRF'] = 'other'
    adapter = adapters.for_action('kubernetes.core.k8s')
    fields = adapter.extract({'state': 'present'}, {'result': resource})
    assert adapter.unclaimed_reasons(fields).leaf_reasons
    assertions = adapter.to_assertions('sno', fields, BINDING)
    if feature == 'targetVRF':
        assert not assertions
    else:
        assert len(assertions) == 1
        assert 'EgressIP' not in repr(assertions)
        assert 'ClusterUserDefinedNetworks' not in repr(assertions)


def test_cluster_target_compares_endpoints_not_credential_filenames(tmp_path, kubeconfig):
    from ansible_collections.converg.verify.plugins.plugin_utils.bindings.api_reader import (
        target_conflict,
    )

    other = tmp_path / 'automation-config'
    data = json.loads(Path(kubeconfig['converg_kubeconfig']).read_text())
    other.write_text(json.dumps(data))
    target = {'target': {'kubeconfig': str(other), 'context': 'converg-reader'}}
    assert not target_conflict(target, kubeconfig)
    data['clusters'][0]['cluster']['server'] = 'https://other.example:6443'
    other.write_text(json.dumps(data))
    assert target_conflict(target, kubeconfig)


def test_target_mismatch_blocks_the_sealed_plan(callback, kubeconfig):
    resource = bodies()['routeadvertisements']['items'][0]
    args = {'resource_definition': resource, 'host': 'https://other.example:6443', 'state': 'present'}
    send(callback, {'action': 'kubernetes.core.k8s', 'resolved_action': 'kubernetes.core.k8s',
        'task_name': 'different endpoint', 'task_no_log': False, 'task_check_mode': False,
        'args': args, 'payload': {'result': resource, 'invocation': {'module_args': args}}, 'hook': 'ok'})
    plan = planning.build_plan(spool.read_tasks(spool.current_run()),
        {'sno': {'converg_platform': 'openshift', **kubeconfig}}, preservation_enabled=False)
    assert [code for code, _ in plan.problems] == ['INTEGRITY_FAILED']
    assert not plan.intents and not plan.obligations


def test_nested_unmapped_spec_fields_are_coverage_leaves():
    resource = next(obj for obj in bodies()['frrconfigurations']['items'] if obj['metadata']['name'] == 'provider-eos')
    neighbor = resource['spec']['bgp']['routers'][0]['neighbors'][0]
    neighbor['toReceive']['allowed']['prefixes'] = ['10.0.0.0/8']
    neighbor['passwordSecret'] = {'name': 'reference', 'namespace': 'other'}
    resource['spec']['bgp']['routers'][0]['routerID'] = '192.0.2.1'
    adapter = adapters.for_action('kubernetes.core.k8s')
    fields = adapter.extract({'state': 'present'}, {'result': resource})
    assert fields['objects'] and not fields['invalid']
    assert set(fields['gaps']) >= {'resource_definition.spec.bgp.routers[0]',
        'resource_definition.spec.bgp.routers[0].neighbors[0].toReceive',
        'resource_definition.spec.bgp.routers[0].neighbors[0].passwordSecret'}


@pytest.mark.parametrize('kind', ['routeadvertisements', 'frrconfigurations'])
def test_inline_definition_survives_changed_returned_spec(callback, kubeconfig, monkeypatch, tmp_path, kind):
    data = bodies()
    returned = (data[kind]['items'][0] if kind == 'routeadvertisements' else
                next(obj for obj in data[kind]['items'] if obj['metadata']['name'] == 'provider-eos'))
    definition = deepcopy(returned)
    for name in ('uid', 'generation', 'resourceVersion'):
        definition['metadata'].pop(name, None)
    if kind == 'routeadvertisements':
        definition['spec']['frrConfigurationSelector'] = {'matchLabels': {'requested': 'yes'}}
    else:
        definition['spec']['bgp']['routers'][0]['neighbors'][0]['asn'] = 64599
    args = {'resource_definition': definition, 'state': 'present'}
    send(callback, {'action': 'kubernetes.core.k8s', 'resolved_action': 'kubernetes.core.k8s',
        'task_name': 'inline intent', 'task_no_log': False, 'task_check_mode': False,
        'args': args, 'payload': {'result': returned, 'invocation': {'module_args': args}}, 'hook': 'ok'})
    plan = planning.build_plan(spool.read_tasks(spool.current_run()),
        {'sno': {'converg_platform': 'openshift', **kubeconfig}}, preservation_enabled=False,
        sampling_policy=plan_for(data).sampling_policy)
    assert not plan.problems and len(plan.intents) == 1
    result, _, _, _ = execute(monkeypatch, tmp_path, kubeconfig, data, plan=plan)
    assert result.status == 'FAIL' and 'STATE_MISMATCH' in result.codes


def test_inline_result_identity_matching_is_independent_of_order():
    data = bodies()
    returned = [data['routeadvertisements']['items'][0],
                next(obj for obj in data['frrconfigurations']['items'] if obj['metadata']['name'] == 'provider-eos')]
    definitions = deepcopy(returned)
    for obj in definitions:
        for name in ('uid', 'generation', 'resourceVersion'):
            obj['metadata'].pop(name, None)
    adapter = adapters.for_action('kubernetes.core.k8s')
    fields = adapter.extract({'state': 'present', 'resource_definition': definitions}, {'result': list(reversed(returned))})
    assert not fields['invalid'] and fields['intent_source'] == 'definition'
    assert [obj['uid'] for obj in fields['objects']] == [obj['metadata']['uid'] for obj in returned]


@pytest.mark.parametrize('problem', ['name', 'kind', 'apiVersion', 'namespace', 'duplicate'])
def test_inline_returned_identity_must_be_unambiguous(problem):
    resource = next(obj for obj in bodies()['frrconfigurations']['items'] if obj['metadata']['name'] == 'provider-eos')
    returned = deepcopy(resource)
    if problem in {'name', 'namespace'}:
        returned['metadata'][problem] = 'different'
    elif problem != 'duplicate':
        returned[problem] = 'different'
    results = [returned, deepcopy(returned)] if problem == 'duplicate' else [returned]
    fields = adapters.for_action('kubernetes.core.k8s').extract(
        {'state': 'present', 'resource_definition': resource}, {'result': results})
    assert fields['invalid'] == ['resource_definition'] and not fields['objects']


def test_partial_inline_definition_keeps_unspecified_stored_fields(callback, kubeconfig, monkeypatch, tmp_path):
    data = bodies()
    returned = data['routeadvertisements']['items'][0]
    definition = {'apiVersion': returned['apiVersion'], 'kind': returned['kind'],
        'metadata': {'name': returned['metadata']['name']},
        'spec': {'frrConfigurationSelector': deepcopy(returned['spec']['frrConfigurationSelector'])}}
    args = {'resource_definition': definition, 'state': 'present'}
    send(callback, {'action': 'kubernetes.core.k8s', 'resolved_action': 'kubernetes.core.k8s',
        'task_name': 'partial inline intent', 'task_no_log': False, 'task_check_mode': False,
        'args': args, 'payload': {'result': returned, 'invocation': {'module_args': args}}, 'hook': 'ok'})
    plan = planning.build_plan(spool.read_tasks(spool.current_run()),
        {'sno': {'converg_platform': 'openshift', **kubeconfig}}, preservation_enabled=False,
        sampling_policy=plan_for(data).sampling_policy)
    assert not plan.problems and len(plan.intents) == 1
    result, _, _, _ = execute(monkeypatch, tmp_path, kubeconfig, data, plan=plan)
    assert result.status == 'PASS', result.summary


def absent_fields(record):
    adapter = adapters.for_action(record['action'])
    return adapter, adapter.extract(record['payload']['invocation']['module_args'], record['payload'])


def test_absent_intake_keeps_identity_uid_and_selectors():
    _, fields = absent_fields(absent_task())
    assert not fields['invalid'] and not fields.get('spec_unknown')
    [obj] = fields['objects']
    assert obj['identity']['name'] == 'default' and obj['record_kind'] == 'routeadvertisements'
    assert obj['uid'] == '311a2bd4-9caf-40d8-b8d5-43133bdc585c'
    assert obj['configuration'] == {
        'advertisements': ['PodNetwork'], 'network_selectors': [{'networkSelectionType': 'DefaultNetwork'}],
        'frr_configuration_selector': {'matchLabels': {}, 'matchExpressions': []},
        'node_selector': {'matchLabels': {}, 'matchExpressions': []}}


def test_absent_maps_to_the_deleted_engine_state():
    from ansible_collections.converg.verify.plugins.plugin_utils.bindings.openshift_advertisement import (
        BINDING,
    )
    from ansible_collections.converg.verify.plugins.plugin_utils.categories import advertisement
    from ansible_collections.converg.verify.plugins.plugin_utils.contract import (
        STATE_SEMANTICS,
        Polarity,
    )

    adapter, fields = absent_fields(absent_task())
    assert 'absent' not in STATE_SEMANTICS and 'absent' in adapter.state_reasons
    [intent] = adapter.withdrawal('sno', fields, BINDING)
    assert intent.state == 'deleted'
    polarity = {item.attribute: item.polarity for item in intent.assertions}
    assert polarity.pop('present') is Polarity.ABSENT and set(polarity.values()) == {Polarity.ASSERTED}
    [item] = advertisement.omega([intent])
    assert item.kind == 'advertisement.withdrawn' and item.peer == 'default'
    selection = advertisement.configuration_value(item.expected['selection'])
    assert selection == {'advertisements': ['PodNetwork'], 'network_selectors': [{'networkSelectionType': 'DefaultNetwork'}],
                         'frr_configuration_selector': {'matchLabels': {}, 'matchExpressions': []},
                         'node_selector': {'matchLabels': {}, 'matchExpressions': []}, 'target_vrf': 'default'}
    assert '-'.join(item.expected['uid']) == '311a2bd4-9caf-40d8-b8d5-43133bdc585c'


def test_absent_stays_refused_until_composition_keeps_the_selectors(callback):
    send(callback, absent_task())
    [record] = spool.read_tasks(spool.current_run())
    result = classify.classify(planning.captured_task(record), HOSTS)
    assert result.klass == 'unsupported' and result.availability_reason == 'unsupported_state'
    assert "converg cannot yet carry the deleted object's selectors into the sealed withdrawal claim." in result.reason


@pytest.mark.parametrize('form', ['name_only', 'missing_selector', 'no_spec'])
def test_absent_without_projectable_selectors_is_withheld(callback, form):
    record = absent_task()
    if form == 'name_only':
        record = deepcopy(next(item for item in json.loads((FIXTURES / 'intake-01-k8s-definition.json').read_text())
                               if item['task_name'].startswith('T04 ')))
    for args in (record['args'], record['payload']['invocation']['module_args']):
        for name in ('definition', 'resource_definition'):
            if name in args and form == 'missing_selector':
                del args[name]['spec']['nodeSelector']
            elif name in args and form == 'no_spec':
                del args[name]['spec']
    adapter, fields = absent_fields(record)
    assert fields['spec_unknown'] and not fields['objects']
    assert adapter.unclaimed_reasons(fields).task_reason == 'arguments_withheld'
    send(callback, record)
    [captured] = spool.read_tasks(spool.current_run())
    result = classify.classify(planning.captured_task(captured), HOSTS)
    assert result.klass == 'unsupported' and result.availability_reason == 'arguments_withheld'


def test_absent_frrconfiguration_is_a_named_gap():
    record = absent_task()
    provider = next(obj for obj in bodies()['frrconfigurations']['items'] if obj['metadata']['name'] == 'provider-eos')
    for args in (record['args'], record['payload']['invocation']['module_args']):
        for name in ('definition', 'resource_definition'):
            if name in args:
                args[name] = deepcopy(provider)
    adapter, fields = absent_fields(record)
    assert not fields['objects'] and 'resource_definition' in fields['gaps']
    assert adapter.unclaimed_reasons(fields).leaf_reasons['resource_definition'] == 'no_admission_for_leaf'


@pytest.mark.parametrize('problem', ['other_uid', 'invalid_uid'])
def test_absent_status_identity_must_be_unambiguous(problem):
    record = absent_task()
    status = record['payload']['result']
    if problem == 'other_uid':
        record['payload']['result'] = {'results': [{'result': status}, {'result': {**status, 'details': {
            **status['details'], 'uid': '00000000-0000-0000-0000-000000000009'}}}]}
    else:
        status['details']['uid'] = SECRET
    _, fields = absent_fields(record)
    assert fields['invalid'] == ['resource_definition'] and not fields['objects']
    assert SECRET not in json.dumps(fields)


def test_k8s_state_reasons_name_every_refused_state():
    from ansible_collections.converg.verify.plugins.plugin_utils import catalogue

    lines = catalogue.render('advertisement').splitlines()
    actions = [line for line in lines if ' | kubernetes.core.' in line or ' | community.okd.' in line
               or ' | redhat.openshift.' in line]
    assert len(actions) == 4 and not any('no reason declared' in line for line in actions)
    assert any('merged: this module spells both as present' in line for line in actions)
    assert any('deleted: this module cannot delete an object' in line for line in actions)
