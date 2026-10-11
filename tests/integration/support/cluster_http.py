"""Recorded bodies at the Kubernetes client's HTTP boundary, never a live endpoint."""
import json
import os
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import urlsplit

from kubernetes.client.rest import RESTClientObject

PATHS = {
    '/api/v1/namespaces/kube-system': 'identity_namespace',
    '/apis/config.openshift.io/v1/clusterversions/version': 'identity_version',
    '/apis/k8s.ovn.org/v1/routeadvertisements': 'routeadvertisements',
    '/apis/frrk8s.metallb.io/v1beta1/namespaces/openshift-frr-k8s/frrconfigurations': 'frrconfigurations',
    '/apis/frrk8s.metallb.io/v1beta1/frrnodestates': 'frrnodestates',
    '/apis/frrk8s.metallb.io/v1beta1/namespaces/openshift-frr-k8s/bgpsessionstates': 'bgpsessionstates',
    '/api/v1/nodes': 'nodes',
}


def recorded(self, method, url, **kwargs):
    path = urlsplit(url).path
    assert method == 'GET' and path in PATHS
    assert kwargs['query_params'] == ([] if PATHS[path].startswith('identity_') else [('limit', 500)])
    assert 'test-token' in kwargs['headers']['authorization']
    bodies = json.loads(Path(os.environ['CONVERG_CLUSTER_BODIES']).read_text())
    if PATHS[path] == 'routeadvertisements' and os.environ.get('CONVERG_CLUSTER_STALE'):
        samples = getattr(self, '_recorded_ra_samples', 0)
        self._recorded_ra_samples = samples + 1
        if samples == 0 or os.environ['CONVERG_CLUSTER_STALE'] == 'always':
            stale = json.loads(Path(os.environ['CONVERG_CLUSTER_STALE_BODY']).read_text())
            bodies['routeadvertisements'] = stale['routeadvertisements']
    with Path(os.environ['CONVERG_CLUSTER_CALLS']).open('a') as stream:
        stream.write(json.dumps({'path': path, 'method': method, 'query': kwargs['query_params']}) + '\n')
    return SimpleNamespace(data=json.dumps(bodies[PATHS[path]]).encode(), release_conn=lambda: None,
                           getheader=lambda name: 'Wed, 07 Oct 2026 00:00:00 GMT')


RESTClientObject.request = recorded
