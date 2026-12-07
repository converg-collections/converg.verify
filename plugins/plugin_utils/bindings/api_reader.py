# SPDX-License-Identifier: GPL-3.0-or-later
"""Bounded, read-only cluster requests with credentials confined to the client."""
from __future__ import annotations

import json
import logging
import time
import warnings
from contextlib import contextmanager
from urllib.parse import urlsplit

from ansible_collections.converg.verify.plugins.plugin_utils.packs.openshift import IDENTITY_COMMAND


@contextmanager
def _private_client():
    """Client diagnostics can include credentials, including exec-plugin stderr."""
    previous = logging.root.manager.disable
    logging.disable(max(previous, logging.CRITICAL))
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            yield
    finally:
        logging.disable(previous)


class Reader:
    """Load only the explicitly declared host kubeconfig, never ambient credentials."""

    def __init__(self, variables, *, now=time.monotonic):
        self._now = now
        self.path = variables.get("converg_kubeconfig")
        self.context = variables.get("converg_context")
        declared = variables.get("converg_credential_source", "converg-reader")
        self.credential = declared if declared in ("converg-reader", "automation-kubeconfig-fallback") else "invalid"
        self.client = None

    def _connect(self):
        if self.credential not in ("converg-reader", "automation-kubeconfig-fallback"):
            raise RuntimeError("cluster_credentials_invalid: unknown credential source")
        if not isinstance(self.path, str) or not self.path or not isinstance(self.context, str) or not self.context:
            raise RuntimeError("cluster_credentials_missing: declare a kubeconfig path and context on the host")
        try:
            from kubernetes import client, config
        except ImportError:
            raise RuntimeError("cluster_client_missing: install requirements-openshift.txt") from None
        try:
            with _private_client():
                configuration = client.Configuration()
                config.load_kube_config(config_file=self.path, context=self.context,
                                        client_configuration=configuration, persist_config=False)
                configuration.debug = False
                configuration.retries = 0
                url = urlsplit(configuration.host)
                if url.scheme != "https" or not url.hostname or url.username or url.password or url.path not in ("", "/") or url.query or url.fragment:
                    raise TypeError
                self.server = f"https://{url.netloc}"
        except Exception:  # noqa: BLE001
            raise RuntimeError("cluster_credentials_invalid: cannot load declared reader configuration") from None
        if not configuration.verify_ssl:
            raise RuntimeError("cluster_credentials_invalid: TLS verification disabled")
        try:
            with _private_client():
                self.client = client.ApiClient(configuration)
        except Exception:  # noqa: BLE001
            raise RuntimeError("cluster_credentials_invalid: cannot load declared reader configuration") from None

    def _get(self, path, timeout, *, listed=False):
        try:
            with _private_client():
                response = self.client.call_api(
                    path, "GET", query_params=[("limit", 500)] if listed else [],
                    header_params={"Accept": "application/json"}, auth_settings=["BearerToken"],
                    _preload_content=False, _request_timeout=timeout,
                )
                try:
                    body = json.loads(response.data)
                    date = response.getheader("Date")
                finally:
                    response.release_conn()
                if not isinstance(body, dict):
                    raise TypeError
                if listed and (body.get("metadata") or {}).get("continue"):
                    raise RuntimeError("cluster_list_truncated: list truncated")
                return body, date
        except Exception as error:  # noqa: BLE001
            status = getattr(error, "status", None)
            if type(status) is int and 100 <= status <= 599:  # pylint: disable=unidiomatic-typecheck
                raise RuntimeError(f"cluster_request_failed: HTTP {status}") from None
            if isinstance(error, RuntimeError) and error.args == ("cluster_list_truncated: list truncated",):
                raise RuntimeError("cluster_list_truncated: list truncated") from None
            raise RuntimeError("cluster_request_failed: transport or response failure") from None

    def __call__(self, command, timeout):
        # The declaration check in observe is authoritative. This also refuses direct writes.
        from ansible_collections.converg.verify.plugins.plugin_utils import bindings
        from ansible_collections.converg.verify.plugins.plugin_utils.packs.openshift import PLATFORM

        if command not in {r.command for (platform, _name, _cell), r in bindings._READ_REGISTRY.items()
                           if platform == PLATFORM.platform}:
            raise RuntimeError("cluster_request_refused: request is not declared")
        started = self._now()
        if self.client is None:
            self._connect()
        if command == IDENTITY_COMMAND:
            namespace, date = self._get("/api/v1/namespaces/kube-system", timeout)
            remaining = timeout - (self._now() - started)
            if remaining <= 0:
                raise RuntimeError("cluster_request_failed: request budget exhausted")
            version, _date = self._get("/apis/config.openshift.io/v1/clusterversions/version", remaining)
            return json.dumps({"namespace": namespace, "version": version, "server": self.server,
                               "credential": self.credential, "date": date})
        method, path = command.split(" ", 1)
        if method not in ("GET", "LIST"):
            raise RuntimeError("cluster_request_refused: only GET and LIST are allowed")
        body, date = self._get(path, timeout, listed=method == "LIST")
        return json.dumps({"body": body, "date": date})


def validate_history(observations, reads):
    """Cluster counters only compare with earlier samples of the same API read."""
    from ansible_collections.converg.verify.plugins.plugin_utils import bindings
    from ansible_collections.converg.verify.plugins.plugin_utils.records import _plain

    requests = {read.read: read for read in reads}
    for observation in observations:
        request = requests[observation.read]
        declared = bindings.declared_read(request.platform, request.read_id, request.cell)
        previous, versions, identity = None, {}, None
        for acquisition in observation.rounds:
            value = _plain(acquisition.value)
            declared.schema(value)
            if request.read_id == 'platform.identity':
                if identity is not None and value != identity:
                    raise ValueError('cluster_identity_changed: identity differs across observation rounds')
                identity = value
            elif 'resource_version' in value:
                current = value['resource_version']
                if current is not None and previous is not None and current < previous:
                    raise ValueError('cluster_resource_version_decreased: list version moved backwards')
                if current is not None:
                    previous = current
                for key, version in value['object_versions'].items():
                    if key in versions and version < versions[key]:
                        raise ValueError('cluster_resource_version_decreased: object version moved backwards')
                    versions[key] = version


def target_conflict(fields, variables):
    """Compare cluster endpoints, allowing different credentials for one cluster."""
    from pathlib import Path
    from urllib.parse import urlsplit

    import yaml

    def endpoint(path, context):
        configuration = yaml.safe_load(Path(path).read_text())
        name = context or configuration.get('current-context')
        selected = next(item['context'] for item in configuration['contexts'] if item['name'] == name)
        server = next(item['cluster']['server'] for item in configuration['clusters'] if item['name'] == selected['cluster'])
        return server

    def address(server):
        url = urlsplit(server)
        ports = {"http": 80, "https": 443}
        if url.scheme not in ports or not url.hostname or url.query or url.fragment:
            raise ValueError("invalid cluster endpoint")
        return url.scheme, url.hostname, url.port or ports[url.scheme], url.path.rstrip("/")

    target = fields.get('target') or {}
    if not target:
        return False
    config = target.get('kubeconfig')
    if not target.get('host') and (not config or config == 'VALUE_SPECIFIED_IN_NO_LOG_PARAMETER'):
        return True
    try:
        reader_server = endpoint(variables['converg_kubeconfig'], variables['converg_context'])
        task_server = target.get('host') or endpoint(config, target.get('context'))
        return address(reader_server) != address(task_server)
    except Exception:  # noqa: BLE001
        raise ValueError('cluster_target_unresolved: cannot compare the declared cluster endpoints') from None
