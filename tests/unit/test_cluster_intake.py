"""Recorded Kubernetes task results through the real capture and classification path."""
import json
from copy import deepcopy
from pathlib import Path

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import (
    adapters,
    adapting,
    classify,
    engine,
    planning,
    spool,
    verdict,
)
from ansible_collections.converg.verify.plugins.plugin_utils import baseline as baseline_record
from ansible_collections.converg.verify.plugins.plugin_utils.bindings.k8s_intake import WITHHELD
from ansible_collections.converg.verify.plugins.plugin_utils.categories import (
    advertisement as category,
)
from support.ledger import anchor_run
from test_capture import callback as capture_callback
from test_capture import make_result
from test_cluster_advertisement import (
    NOTICE,
    SECRET,
    absent_task,
    bodies,
    decoded_values,
    execute,
    plan_for,
)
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
    'T04': 'supported_config', 'T05': 'check_mode_config', 'T06': 'supported_config',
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
            # Deleted by name only: the Status names the deleted object's uid, which the claim keeps.
            [obj] = record['fields']['objects']
            assert obj['uid'] == '311a2bd4-9caf-40d8-b8d5-43133bdc585c' and obj['configuration'] is None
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
            'host': 'https://cluster.example:6443',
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


def test_configuration_only_scope(callback, kubeconfig, monkeypatch, tmp_path):
    data = bodies()
    provider = next(obj for obj in data['frrconfigurations']['items'] if obj['metadata']['name'] == 'provider-eos')
    args = {'resource_definition': provider, 'state': 'present'}
    plan = recorded_plan(callback, kubeconfig, [{'action': 'kubernetes.core.k8s',
        'resolved_action': 'kubernetes.core.k8s', 'task_name': 'Configure FRR', 'task_no_log': False,
        'task_check_mode': False, 'args': args, 'payload': {'result': provider,
        'invocation': {'module_args': args}}, 'hook': 'ok'}])
    assert [item.kind for item in plan.obligations] == ['advertisement.configured']
    result, _, _, _ = execute(monkeypatch, tmp_path, kubeconfig, data, plan=plan)
    assert result.status == 'PASS', result.summary
    assert 'FRRConfiguration settings only' in result.scope['intent']['domain']
    assert 'FRRConfiguration settings only' in result.summary
    assert 'realization' not in result.summary
    assert NOTICE in result.summary


@pytest.mark.parametrize('kind', ['routeadvertisements', 'no-result', 'other', 'other-version'])
def test_failed_api_task_scope(callback, kubeconfig, kind):
    resource = bodies()['routeadvertisements']['items'][0]
    if kind == 'other':
        resource = {'apiVersion': 'v1', 'kind': 'ConfigMap', 'metadata': {'name': 'other'}}
    if kind == 'other-version':
        resource['apiVersion'] = 'example.invalid/v1'
    if kind != 'routeadvertisements':
        for field in ('uid', 'generation', 'resourceVersion'):
            resource['metadata'].pop(field, None)
    args = {'resource_definition': resource, 'state': 'present'}
    payload = {'invocation': {'module_args': args}}
    if kind == 'routeadvertisements':
        payload['result'] = resource
    send(callback, {'action': 'kubernetes.core.k8s', 'resolved_action': 'kubernetes.core.k8s',
        'task_name': 'OpenShift RouteAdvertisements', 'task_no_log': False, 'task_check_mode': False,
        'args': args, 'payload': payload, 'hook': 'failed'})
    plan = planning.build_plan(spool.read_tasks(spool.current_run()),
        {'sno': {'converg_platform': 'openshift', **kubeconfig}}, preservation_enabled=False)
    assert not plan.obligations and not plan.reads
    assert [code for code, _ in plan.problems] == ['AUTOMATION_FAILED']
    assert plan.to_dict().get('unchecked', []) == ([] if kind.startswith('other') else ['advertisement.realized'])


@pytest.mark.parametrize('mode', ['audit', 'enforce'])
def test_mixed_failure_cannot_assign_configuration_proof_to_route(callback, kubeconfig, monkeypatch, tmp_path, mode):
    data = bodies()
    provider = next(obj for obj in data['frrconfigurations']['items'] if obj['metadata']['name'] == 'provider-eos')
    resources = [provider, data['routeadvertisements']['items'][0]]
    records = []
    for resource in resources:
        args = {'resource_definition': resource, 'state': 'present'}
        records.append({'action': 'kubernetes.core.k8s', 'resolved_action': 'kubernetes.core.k8s',
            'task_name': resource['kind'], 'task_no_log': False, 'task_check_mode': False,
            'args': args, 'payload': {'result': resource, 'invocation': {'module_args': args}}, 'hook': 'ok'})
    plan = recorded_plan(callback, kubeconfig, records)
    data['frrnodestates']['items'] = []
    outcome = {}

    def swap(run):
        record = spool.read_document(run, 'verdict')
        assert record['status'] == 'FAIL' and record['summary'].count(NOTICE) == 1
        intent = record['scope']['intent']
        config, route = intent['domains']
        assert (config['kind'], config['proven']) == (category.CONFIGURED, 1)
        assert (route['kind'], route['proven']) == (category.REALIZED, 0)
        config['proven'], route['proven'] = 0, 1
        intent['domain'] = verdict.render_domains(intent['domains'])
        record['summary'] = verdict.bounded_summary(record['summary'].split('; scope: ')[0],
                                                    record['scope'], record['preservation'])
        (run.path / 'verdict.json').write_text(json.dumps(record))
        anchor_run(run)

    execute(monkeypatch, tmp_path, kubeconfig, data, plan=plan, tamper=swap, outcome=outcome, mode=mode)
    assert 'proof counts' in str(outcome['error'])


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
    assert 'absent' not in STATE_SEMANTICS and 'absent' not in adapter.state_reasons
    assert adapter.engine_states['absent'] == 'deleted' and 'absent' in adapter.states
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


def recorded(label):
    """One recorded intake task by its label."""
    return deepcopy(next(item for item in json.loads((FIXTURES / 'intake-01-k8s-definition.json').read_text())
                         if item['task_name'].startswith(label + ' ')))


def recorded_plan(callback, kubeconfig, records):
    """Capture each task through the callback, then classify, compose and seal the plan.

    The recorded tasks name the recording host's kubeconfig; it is dropped so the task targets
    the observation endpoint, as a play against one cluster does.
    """
    for record in records:
        for args in (record['args'], record['payload']['invocation']['module_args']):
            args.pop('kubeconfig', None)
        send(callback, record)
    plan = planning.build_plan(spool.read_tasks(spool.current_run()),
        {'sno': {'converg_platform': 'openshift', **kubeconfig}}, preservation_enabled=False,
        sampling_policy=plan_for(bodies()).sampling_policy)
    assert not plan.problems, plan.problems
    return plan


def rows_of(plan):
    return [[row.to_dict() for row in item.rows] for item in plan.obligations]


def test_absent_task_seals_one_withdrawal(callback, kubeconfig, monkeypatch, tmp_path):
    """K-abs through capture, classification, composition and omega: the same withdrawal as the intake path seals, then PASS."""
    from test_cluster_advertisement import withdrawal_plan

    plan = recorded_plan(callback, kubeconfig, [absent_task()])
    [record] = spool.read_tasks(spool.current_run())
    assert classify.classify(planning.captured_task(record), HOSTS).klass == 'supported_config'
    [intent] = plan.intents
    assert intent.state == 'deleted'
    assert {(a.attribute, a.polarity.value) for a in intent.assertions} == {
        ('present', 'absent'), ('record_kind', 'asserted'), ('uid', 'asserted'), ('advertisements', 'asserted'),
        ('network_selectors', 'asserted'), ('frr_configuration_selector', 'asserted'), ('node_selector', 'asserted')}
    assert [item.kind for item in plan.obligations] == ['advertisement.withdrawn']
    assert rows_of(plan) == rows_of(withdrawal_plan())
    result, _, _, _ = execute(monkeypatch, tmp_path, kubeconfig, bodies('lifecycle-a-after-delete'), plan=plan)
    assert result.status == 'PASS', result.summary


def test_present_then_absent_is_one_withdrawal(callback, kubeconfig, monkeypatch, tmp_path):
    """The false-PASS case on the real category: the delete never merges into the earlier present task."""
    plan = recorded_plan(callback, kubeconfig, [recorded('T02'), absent_task()])
    [intent] = plan.intents
    assert intent.state == 'deleted' and intent.sources == (1, 2)
    assert intent.get('present') is True and next(
        a for a in intent.assertions if a.attribute == 'present').polarity.value == 'absent'
    assert 'generation' not in {a.attribute for a in intent.assertions}
    assert [item.kind for item in plan.obligations] == ['advertisement.withdrawn']
    data = bodies()
    data['routeadvertisements']['items'][0]['metadata']['uid'] = '311a2bd4-9caf-40d8-b8d5-43133bdc585c'
    result, _, _, _ = execute(monkeypatch, tmp_path, kubeconfig, data, plan=plan)
    assert result.status == 'FAIL' and 'STATE_MISMATCH' in result.codes, result.summary
    assert 'INTEGRITY_FAILED' not in result.codes
    assert 'RouteAdvertisements default is still configured' in result.summary


def test_absent_then_present_is_one_realized_claim(callback, kubeconfig):
    plan = recorded_plan(callback, kubeconfig, [absent_task(), recorded('T02')])
    [intent] = plan.intents
    assert intent.state == 'replaced' and 'earlier_context' not in {a.attribute for a in intent.assertions}
    assert [item.kind for item in plan.obligations] == ['advertisement.realized']


def test_name_only_delete_seals_the_returned_uid(callback, kubeconfig):
    plan = recorded_plan(callback, kubeconfig, [recorded('T04')])
    [intent] = plan.intents
    assert {a.attribute for a in intent.assertions} == {'present', 'record_kind', 'uid'}
    [item] = plan.obligations
    assert item.kind == 'advertisement.withdrawn' and 'selection' not in item.expected
    scope = next(row.scope for row in item.rows if getattr(row, 'scope', None) and row.scope.selection)
    assert '-'.join(scope.selection['deleted_uid']) == '311a2bd4-9caf-40d8-b8d5-43133bdc585c'
    assert 'entries' not in scope.selection and 'earlier' not in scope.selection


def test_absent_needs_an_enumerating_cluster_read(callback, monkeypatch):
    from dataclasses import replace

    from ansible_collections.converg.verify.plugins.plugin_utils import bindings
    from ansible_collections.converg.verify.plugins.plugin_utils.bindings.openshift_advertisement import (
        BINDING,
    )

    lookup = replace(BINDING, reads=tuple(replace(read, enumerates=False) for read in BINDING.reads))
    monkeypatch.setitem(bindings.REGISTRY, ('advertisement', 'openshift'), lookup)
    send(callback, absent_task())
    [record] = spool.read_tasks(spool.current_run())
    result = classify.classify(planning.captured_task(record), HOSTS)
    assert result.klass == 'unsupported' and result.availability_reason == 'no_certified_enumeration'


@pytest.mark.parametrize('form', ['name_only_without_uid', 'missing_selector', 'no_spec'])
def test_absent_without_projectable_selectors_is_withheld(callback, form):
    """A definition missing a selector is never guessed at; a name-only delete needs the returned uid."""
    record = absent_task()
    if form == 'name_only_without_uid':
        record = recorded('T04')
        del record['payload']['result']['details']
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
    assert [line.split(' | ')[3] for line in actions] == [
        'absent, patched, present', 'absent, patched, present', 'patched, present', 'absent, patched, present']
    assert any('merged: this module spells both as present' in line for line in actions)
    assert any('deleted: this module cannot delete an object' in line for line in actions)


def node_selector(hostnames):
    return {'matchExpressions': [{'key': 'kubernetes.io/hostname', 'operator': 'In', 'values': list(hostnames)}]}


def selecting(record, name, hostnames):
    """A recorded RouteAdvertisements task whose node selector names these hosts (synthetic edit)."""
    record['task_name'] = f"{record['task_name'].split()[0]} {name}"
    specs = [args[key]['spec'] for args in (record['args'], record['payload']['invocation']['module_args'])
             for key in ('definition', 'resource_definition') if isinstance(args.get(key), dict)]
    if record['payload']['result'].get('kind') == 'RouteAdvertisements':
        specs.append(record['payload']['result']['spec'])
    for spec in specs:
        spec['nodeSelector'] = node_selector(hostnames)
    return record


@pytest.mark.parametrize('fixture,expected', [('lifecycle-a-generated-remaining', 'FAIL'),
                                              ('lifecycle-a-after-delete', 'PASS')])
def test_modify_then_delete_scopes_every_selector_of_the_run(callback, kubeconfig, monkeypatch, tmp_path,
                                                            fixture, expected):
    """Present with selector A, modify to A plus B, delete with the stale definition A.

    A selects no node of the cluster; B selects node sno. The generated object for the sno
    triple remains in the first fixture and is withdrawn in the second. The deleted object's
    own definition never selected the triple, so only the union with the earlier tasks does.
    """
    tasks = [selecting(recorded('T02'), 'selector A', ['other']),
             selecting(recorded('T02'), 'selector A plus B', ['other', 'sno']),
             selecting(absent_task(), 'delete with definition A', ['other'])]
    plan = recorded_plan(callback, kubeconfig, tasks)
    [intent] = plan.intents
    assert intent.state == 'deleted' and intent.get('node_selector') == {'matchLabels': {}, 'matchExpressions': [
        {'key': 'kubernetes.io/hostname', 'operator': 'In', 'values': ['other']}]}
    assert [snapshot['node_selector']['matchExpressions'][0]['values'] for snapshot in intent.get('earlier_context')] == [
        ['other'], ['other', 'sno']]
    [item] = plan.obligations
    assert item.kind == 'advertisement.withdrawn' and len({entry['selection'] for entry in item.expected['earlier']}) == 2
    result, _, _, _ = execute(monkeypatch, tmp_path, kubeconfig, bodies(fixture), plan=plan)
    assert result.status == expected, result.summary
    if expected == 'FAIL':
        assert 'STATE_MISMATCH' in result.codes
        assert 'only the deleted object selected is still generated' in result.summary
    else:
        assert ('; widened by the selectors 2 earlier tasks in this run gave the object; 10.128.0.0/23 from' in
                ' '.join(finding.detail for finding in result.findings))


T04_UID = '311a2bd4-9caf-40d8-b8d5-43133bdc585c'
FALLBACK_TAIL = ('a definition that differed from the object on the cluster would scope this claim wrongly; '
                 'add converg.verify.baseline before the change')


def before(uid=T04_UID, **spec):
    """The committed baseline bodies; when ``uid`` is given, RouteAdvertisements 'default' carries it (patched)."""
    data = bodies()
    ra = data['routeadvertisements']['items'][0]
    if uid is not None:
        ra['metadata']['uid'] = uid
    ra['spec'].update(spec)
    return data


def decided(callback, kubeconfig, monkeypatch, tmp_path, tasks, fixture, baseline, outcome=None):
    plan = recorded_plan(callback, kubeconfig, tasks)
    outcome = {} if outcome is None else outcome
    result, _, _, _ = execute(monkeypatch, tmp_path, kubeconfig, bodies(fixture), plan=plan, baseline=baseline,
                              outcome=outcome)
    # The replay property: the live decision equals the recomputation from the sealed plan,
    # the fragment and the baseline document.
    assert outcome['published']['status'] == result.status
    assert outcome['published']['summary'] == result.summary
    return result, plan


def test_name_only_delete_scoped_by_the_object_read_before_the_change(callback, kubeconfig, monkeypatch, tmp_path):
    """Headline: the real T04 delete by name, scoped by the real pre-change read of the same object.

    The baseline bodies and the recorded delete come from different lab sessions, so the
    baseline 'default' is patched to carry the uid T04's Status returned.
    """
    result, _ = decided(callback, kubeconfig, monkeypatch, tmp_path, [recorded('T04')], 'lifecycle-a-after-delete',
                        before())
    assert result.status == 'PASS', result.summary
    details = ' '.join(finding.detail for finding in result.findings)
    assert ("scoped by the object's own selectors read before the change (its uid begins 311a2bd4); "
            "10.128.0.0/23 from 192.168.126.10 to 192.168.126.2: holds") in details, details


def test_name_only_delete_without_a_baseline_is_unknown(callback, kubeconfig, monkeypatch, tmp_path):
    from ansible_collections.converg.verify.plugins.plugin_utils import contract

    outcome = {}
    result, plan = decided(callback, kubeconfig, monkeypatch, tmp_path, [recorded('T04')],
                           'lifecycle-a-after-delete', None, outcome)
    # No later read can place the scope: the claim ends after one round, never at the deadline.
    assert result.status == 'FAIL' and result.codes == ['EVIDENCE_UNAVAILABLE'], result.summary
    assert outcome['rounds'] == 1
    assert ("the deleted object's selectors are unknown: the task carried no definition and no complete read of "
            "sno before the change was taken; add converg.verify.baseline before the change") in result.summary
    assert 'no later read can change this' in result.summary
    assert 'still configured' not in result.summary and 'not the object' not in result.summary
    # The object-absence and uid rows still evaluate and hold on the read.
    family = category.decode('sno', decoded_values(bodies('lifecycle-a-after-delete')), category.CELL, unreadable={})
    rows = plan.obligations[0].rows
    assert engine.evaluate_row(rows[0], family.get(rows[0].subject)).status is contract.RowStatus.PROVEN
    assert engine.evaluate_set_row(rows[1], family).status is contract.RowStatus.PROVEN
    assert {engine.evaluate_set_row(row, family).reason for row in rows[2:]} == {'scope_undetermined'}


def test_name_only_delete_with_another_object_in_the_baseline_is_unknown(callback, kubeconfig, monkeypatch, tmp_path):
    """The committed baseline as recorded: its 'default' carries uid bbfe8e21..., not T04's."""
    outcome = {}
    result, plan = decided(callback, kubeconfig, monkeypatch, tmp_path, [recorded('T04')], 'lifecycle-a-after-delete',
                           before(uid=None), outcome)
    assert result.status == 'FAIL' and result.codes == ['EVIDENCE_UNAVAILABLE'], result.summary
    assert outcome['rounds'] == 1
    # The object-absence and uid rows hold on the read; only the scoped rows are unknown.
    family = category.decode('sno', decoded_values(bodies('lifecycle-a-after-delete')), category.CELL, unreadable={})
    rows = plan.obligations[0].rows
    assert engine.evaluate_row(rows[0], family.get(rows[0].subject)).reason is None
    assert engine.evaluate_set_row(rows[1], family).reason is None
    assert ("the task carried no definition and the read of sno before the change holds no RouteAdvertisements "
            "with the deleted object's uid, which begins 311a2bd4") in result.summary


def test_stale_definition_loses_to_the_object_read_before_the_change(callback, kubeconfig, monkeypatch, tmp_path):
    """The definition selects no node; the object the cluster held (patched to K-abs's uid) selected sno."""
    record = selecting(absent_task(), 'stale definition', ['edge'])
    result, _ = decided(callback, kubeconfig, monkeypatch, tmp_path, [record], 'lifecycle-a-generated-remaining',
                        before())
    assert result.status == 'FAIL' and 'STATE_MISMATCH' in result.codes, result.summary
    assert 'only the deleted object selected is still generated' in result.summary


@pytest.mark.parametrize('fixture,expected', [('lifecycle-a-after-delete', 'PASS'),
                                              ('lifecycle-a-generated-remaining', 'FAIL'),
                                              ('lifecycle-a-nodestate-lagging', 'FAIL')])
def test_definition_scope_without_a_baseline_says_so(callback, kubeconfig, monkeypatch, tmp_path, fixture, expected):
    result, _ = decided(callback, kubeconfig, monkeypatch, tmp_path, [absent_task()], fixture, None)
    assert result.status == expected, result.summary
    text = result.summary if expected == 'FAIL' else ' '.join(finding.detail for finding in result.findings)
    if expected == 'PASS':
        assert ("scoped by the task's definition: no complete read of sno before the change was taken; "
                + FALLBACK_TAIL + "; 10.128.0.0/23 from") in text, text
    else:
        assert 'only the deleted object selected is still' in text


def test_same_name_other_uid_is_never_matched(callback, kubeconfig, monkeypatch, tmp_path):
    """A baseline 'default' with another uid is another object: the definition scopes, and says why."""
    result, _ = decided(callback, kubeconfig, monkeypatch, tmp_path, [absent_task()], 'lifecycle-a-after-delete',
                        before(uid=None))
    assert result.status == 'PASS', result.summary
    details = ' '.join(finding.detail for finding in result.findings)
    assert ("scoped by the task's definition: the read of sno before the change holds no RouteAdvertisements with "
            "the deleted object's uid, which begins 311a2bd4; " + FALLBACK_TAIL) in details, details


def test_baseline_object_in_another_vrf_selected_nothing_here(callback, kubeconfig, monkeypatch, tmp_path):
    result, _ = decided(callback, kubeconfig, monkeypatch, tmp_path, [recorded('T04')],
                        'lifecycle-a-generated-remaining', before(targetVRF='red'))
    assert result.status == 'PASS', result.summary
    details = ' '.join(finding.detail for finding in result.findings)
    assert ("scoped by the object's own selectors read before the change (its uid begins 311a2bd4); every "
            "combination the deleted object selected is still selected by another RouteAdvertisements") in details


def test_deleted_uid_edit_is_integrity_failure(callback, kubeconfig, monkeypatch, tmp_path):
    outcome = {}

    def tamper(run):
        stored = spool.read_document(run, 'plan')
        row = next(row for row in stored['obligations'][0]['rows'] if row.get('scope', {}).get('selection'))
        row['scope']['selection']['deleted_uid'][0] = '00000000'
        (run.path / 'plan.json').write_text(json.dumps(stored))

    plan = recorded_plan(callback, kubeconfig, [recorded('T04')])
    result, _, _, _ = execute(monkeypatch, tmp_path, kubeconfig, bodies('lifecycle-a-after-delete'), plan=plan,
                              baseline=before(), tamper=tamper, outcome=outcome)
    assert result.status == 'PASS', result.summary
    assert 'INTEGRITY_FAILED' in outcome['error']


def test_name_only_delete_scoped_by_the_baseline_settles_in_the_observer(callback, kubeconfig, monkeypatch, tmp_path):
    """The headline case through the real observer: it reads the accepted baseline and stops once settled."""
    plan = recorded_plan(callback, kubeconfig, [recorded('T04')])
    outcome = {}
    result, _, _, _ = execute(monkeypatch, tmp_path, kubeconfig, bodies('lifecycle-a-after-delete'), plan=plan,
                              baseline=before(), outcome=outcome)
    assert result.status == 'PASS', result.summary
    assert outcome['rounds'] == plan.obligations[0].required_samples


def test_observer_never_uses_an_edited_baseline(callback, kubeconfig, monkeypatch, tmp_path):
    """A baseline document edited after it was anchored is not read by the observer.

    The document is edited before observe and restored before decide, so only the observer
    saw the edit. Not trusting it, the observer acts as if no baseline was taken: the scope can
    never be placed, so it stops after one round, and the decision has too few samples to pass.
    """
    name = baseline_record.document_name('sno')
    kept = {}

    def edit(run):
        path = run.path / (name + '.json')
        kept['text'] = path.read_text()
        document = json.loads(kept['text'])
        document['observations'][0]['rounds'][0]['timing']['read_started_monotonic'] -= 0.0001
        path.write_text(json.dumps(document))

    def restore(run):
        (run.path / (name + '.json')).write_text(kept['text'])

    plan = recorded_plan(callback, kubeconfig, [recorded('T04')])
    outcome = {}
    result, _, _, _ = execute(monkeypatch, tmp_path, kubeconfig, bodies('lifecycle-a-after-delete'), plan=plan,
                              baseline=before(), outcome=outcome, before_observe=edit, after_observe=restore)
    assert outcome['rounds'] == 1 < plan.obligations[0].required_samples
    assert result.status == 'FAIL' and result.codes == ['CONVERGENCE_TIMEOUT'], result.summary
    assert 'required 3 consecutive healthy samples, but the retained sample values prove 1' in result.summary


@pytest.mark.parametrize('problem', ['edited', 'unsealed', 'unanchored', 'rejected', 'missing'])
def test_observer_baseline_needs_the_decision_acceptance(monkeypatch, tmp_path, kubeconfig, problem):
    """The observer's baseline passes the same anchor, digest and seal checks the decision applies."""
    from types import SimpleNamespace

    from ansible_collections.converg.verify.plugins.action import observe as observe_action
    from support.ledger import anchor_run
    from test_cluster_advertisement import collect_baseline

    plan = plan_for(bodies())
    spool.close_run()
    run = spool.open_run(base_dir=tmp_path / 'spool')
    try:
        spool.seal_run(run)
        document = collect_baseline(monkeypatch, kubeconfig, before(), SimpleNamespace(value=1000.0))
        name = baseline_record.document_name('sno')
        if problem not in {'missing', 'unanchored'}:
            spool.write_document(run, name, document)
        ended = max(item['rounds'][0]['timing']['read_ended_monotonic'] for item in document['observations'])
        plan.preservation['started_monotonic'] = ended + 0.001
        plan.baseline = baseline_record.seal([document], plan.devices, plan.preservation['started_monotonic'])
        sealed = {**plan.to_dict(), 'digest': plan.digest()}
        anchor_run(run)
        assert observe_action._accepted_baseline(run, sealed, 'sno') is not None or problem in {'missing', 'unanchored'}
        if problem == 'unanchored':
            spool.write_document(run, name, document)
        if problem == 'edited':
            changed = deepcopy(document)
            changed['observations'][0]['rounds'][0]['timing']['read_started_monotonic'] -= 0.0001
            (run.path / (name + '.json')).write_text(json.dumps(changed))
        elif problem == 'unsealed':
            sealed = {**sealed, 'baseline': {**sealed['baseline'], 'sno': {**sealed['baseline']['sno'],
                                                                          'sha256': '0' * 64}}}
        elif problem == 'rejected':
            sealed = {**sealed, 'baseline': {'sno': {'rejected': 'baseline_after_first_mutation'}}}
        assert observe_action._accepted_baseline(run, sealed, 'sno') is None
    finally:
        spool.close_run()
