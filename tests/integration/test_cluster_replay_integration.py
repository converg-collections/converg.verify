"""Real role and production sampling against recorded API bodies, with no cluster."""
import json
import os
import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parents[2]
SUPPORT = Path(__file__).with_name('support')
FIXTURES = REPO / 'tests/unit/fixtures/cluster'
TOKEN, SECRET = 'test-token', 'test-secret'
CASES = {'baseline': 'PASS', 'case-c1-ra-selects-no-frrconfiguration': 'FAIL',
    'case-c2-router-inbound-policy-rejects': 'PASS', 'case-c3-frrconfiguration-wrong-peer-asn': 'PASS',
    'case-c4-frrconfiguration-selects-no-node': 'FAIL', 'case-c5-ra-network-not-selected': 'FAIL',
    'case-c6-ra-egressip-only-no-egressips': 'FAIL', 'case-c7-ra-nodeselector-no-match': 'FAIL',
    'case-c8-router-has-better-static-route': 'PASS', 'case-c9-frr-pod-restart': 'PASS',
    'case-c10-ra-spec-update-generation': 'PASS',
    'case-c10-stale-then-fresh': 'PASS', 'case-c10-stuck-stale': 'FAIL'}


def replay(root, case):
    root.mkdir()
    source = REPO / '.collections/ansible_collections/kubernetes/core'
    assert source.is_dir(), 'kubernetes.core must be installed for the integration gate'
    collections = root / 'collections/ansible_collections'
    (collections / 'converg').mkdir(parents=True)
    (collections / 'converg/verify').symlink_to(REPO, target_is_directory=True)
    plugins = collections / 'kubernetes/core/plugins'
    plugins.mkdir(parents=True)
    (plugins / 'module_utils').symlink_to(source / 'plugins/module_utils', target_is_directory=True)
    (plugins / 'modules').symlink_to(source / 'plugins/modules', target_is_directory=True)
    (plugins / 'action').mkdir()
    shutil.copyfile(SUPPORT / 'cluster_config.py', plugins / 'action/k8s.py')
    evolving = case in {'case-c10-stale-then-fresh', 'case-c10-stuck-stale'}
    body_case = 'case-c10-ra-spec-update-generation' if evolving else case
    bodies = json.loads((FIXTURES / (body_case + '.json')).read_text())
    for key, listing in bodies.items():
        if not isinstance(listing, dict):
            continue
        for obj in listing.get('items', []):
            obj['metadata'].setdefault('annotations', {})['private'] = SECRET
            for condition in obj.get('status', {}).get('conditions', []):
                condition['message'] = SECRET
            if key == 'frrnodestates':
                obj['status']['runningConfig'] += '\n neighbor 192.168.126.2 password ' + SECRET + '\n'
    (root / 'bodies.json').write_text(json.dumps(bodies))
    resource = (bodies['routeadvertisements']['items'] or
                json.loads((FIXTURES / 'baseline.json').read_text())['routeadvertisements']['items'])[0]
    failed = case.startswith('case-c7')
    if failed:
        for field in ('uid', 'generation', 'resourceVersion'):
            resource['metadata'].pop(field, None)
    response = {'msg': 'recorded API rejection'} if failed else {'result': resource}
    (root / 'configured.json').write_text(json.dumps({'changed': not failed, 'failed': failed, **response}))
    kubeconfig = root / 'reader.json'
    kubeconfig.write_text(json.dumps({'apiVersion': 'v1', 'kind': 'Config',
        'clusters': [{'name': 'cluster', 'cluster': {'server': 'https://cluster.example:6443'}}],
        'users': [{'name': 'converg-reader', 'user': {'token': TOKEN}}],
        'contexts': [{'name': 'converg-reader', 'context': {'cluster': 'cluster', 'user': 'converg-reader'}}],
        'current-context': 'converg-reader'}))
    common = {'ansible_connection': 'local', 'ansible_python_interpreter': sys.executable}
    inventory = {'all': {'hosts': {'sno': {**common, 'converg_platform': 'openshift',
        'converg_kubeconfig': str(kubeconfig), 'converg_context': 'converg-reader'}, 'localhost': common}}}
    playbook = [{'hosts': 'sno', 'gather_facts': False, 'tasks': [
        {'name': 'Apply recorded resource', 'kubernetes.core.k8s': {'state': 'present', 'resource_definition': resource,
            'api_key': TOKEN}, 'ignore_errors': True}]},
        {'hosts': 'localhost', 'gather_facts': False, 'vars': {'converg_preservation': False,
            'converg_artifact_dir': str(root / 'evidence')},
         'roles': ['converg.verify.run']}]
    for filename, value in [('inventory.yml', inventory), ('playbook.yml', playbook)]:
        (root / filename).write_text(yaml.safe_dump(value))
    injection = root / 'python'
    injection.mkdir()
    shutil.copyfile(SUPPORT / 'cluster_http.py', injection / 'cluster_http.py')
    (injection / 'sitecustomize.py').write_text('import cluster_http\n')
    env = {key: value for key, value in os.environ.items() if not key.startswith(('ANSIBLE_', 'CONVERG_'))}
    env.update({'ANSIBLE_COLLECTIONS_PATH': str(collections.parent), 'ANSIBLE_COLLECTIONS_SCAN_SYS_PATH': 'False',
        'ANSIBLE_CALLBACKS_ENABLED': 'converg.verify.capture', 'ANSIBLE_NOCOLOR': 'True',
        'ANSIBLE_LOCAL_TEMP': str(root / 'ansible-tmp'), 'PYTHONPATH': str(injection),
        'CONVERG_CAPTURE_DIR': str(root / 'spool'), 'CONVERG_CLUSTER_BODIES': str(root / 'bodies.json'),
        'CONVERG_CLUSTER_CONFIG': str(root / 'configured.json'), 'CONVERG_CLUSTER_CALLS': str(root / 'calls.jsonl')})
    if evolving:
        env['CONVERG_CLUSTER_STALE'] = 'once' if case.endswith('then-fresh') else 'always'
        env['CONVERG_CLUSTER_STALE_BODY'] = str(FIXTURES / 'case-c10-stale-generation.json')
    result = subprocess.run([str(REPO / '.venv-dev/bin/ansible-playbook'), '-i', str(root / 'inventory.yml'),
        str(root / 'playbook.yml')], env=env, cwd=root, capture_output=True, text=True, timeout=200, check=False)
    (root / 'output.log').write_text(result.stdout + result.stderr)
    assert TOKEN not in result.stdout + result.stderr and SECRET not in result.stdout + result.stderr
    documents = list((root / 'evidence').glob('converg-*.json'))
    assert len(documents) == 1, result.stdout + result.stderr
    published = json.loads(documents[0].read_text())['result']
    assert published['status'] == CASES[case], result.stdout + result.stderr
    assert (result.returncode == 0) == (published['status'] == 'PASS'), result.stdout + result.stderr
    for directory in (root / 'spool', root / 'evidence'):
        for path in directory.rglob('*'):
            if path.is_file():
                assert TOKEN.encode() not in path.read_bytes() and SECRET.encode() not in path.read_bytes(), path
    notice = 'OpenShift route checks cover the cluster only. Converg did not check this route on the external router.'
    assert notice in published['summary']
    assert any(notice in line and 'converg ' + published['status'] + ':' in line
               for line in result.stdout.splitlines())
    if failed:
        assert published['failure_codes'] == ['AUTOMATION_FAILED', 'NO_VERIFIABLE_INTENT']
        assert 'No check ran for the failed task' in published['summary']
        assert not published['scope']['intent']['obligations']
        assert not (root / 'calls.jsonl').exists()
    else:
        calls = [json.loads(line) for line in (root / 'calls.jsonl').read_text().splitlines()]
        assert len(calls) >= 21 and len({call['path'] for call in calls}) == 7
        if case == 'case-c10-stale-then-fresh':
            assert len(calls) == 28
    return case, published['status']


@pytest.mark.slow
def test_recorded_cases_through_real_role(tmp_path):
    # Independent Ansible processes retain the unmodified production sampling policy.
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(lambda case: replay(tmp_path / case, case), CASES))
    assert dict(results) == CASES
