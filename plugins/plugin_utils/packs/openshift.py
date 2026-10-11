# SPDX-License-Identifier: GPL-3.0-or-later
"""OpenShift platform declaration and projected cluster identity."""
import json
import re
from collections.abc import Mapping
from urllib.parse import urlsplit

from ansible_collections.converg.verify.plugins.plugin_utils.contract import Cell, Platform, Read
from ansible_collections.converg.verify.plugins.plugin_utils.packs.base import (
    PackError,
    PlatformPack,
)

IDENTITY_COMMAND = "GET /api/v1/namespaces/kube-system; GET /apis/config.openshift.io/v1/clusterversions/version"
UUID = re.compile(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}")


def validate_identity(value):
    if not isinstance(value, Mapping) or set(value) != {"namespace_uid", "cluster_id", "version", "image", "server", "credential"}:
        raise ValueError("cluster identity has invalid fields")
    if any(not isinstance(v, str) for v in value.values()):
        raise ValueError("cluster identity has invalid types")
    if not UUID.fullmatch(value["namespace_uid"]) or not UUID.fullmatch(value["cluster_id"]):
        raise ValueError("cluster identity has invalid identifiers")
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:[.+-][a-zA-Z0-9.-]+)?", value["version"]):
        raise ValueError("cluster identity has invalid version")
    if not re.fullmatch(r"[a-zA-Z0-9._:/-]+@sha256:[0-9a-f]{64}", value["image"]):
        raise ValueError("cluster identity has invalid release digest")
    url = urlsplit(value["server"])
    if url.scheme != "https" or not url.hostname or url.username or url.password or url.path or url.query or url.fragment:
        raise ValueError("cluster identity has invalid server")
    if value["credential"] not in ("converg-reader", "automation-kubeconfig-fallback"):
        raise ValueError("cluster identity has invalid credential source")


def parse_identity(raw):
    try:
        source = json.loads(raw)
        desired = source["version"]["status"]["desired"]
        value = {"namespace_uid": source["namespace"]["metadata"]["uid"],
                 "cluster_id": source["version"]["spec"]["clusterID"],
                 "version": desired["version"], "image": desired["image"],
                 "server": source["server"], "credential": source["credential"]}
        validate_identity(value)
        return value
    except Exception:  # noqa: BLE001
        raise PackError("cluster_identity_invalid: cannot project cluster identity") from None


IDENTITY = Read("platform.identity", Cell(), IDENTITY_COMMAND, parse_identity, True,
                enumerates=False, schema=validate_identity)
PLATFORM = Platform("openshift", ("kubernetes",), "kubernetes.core.", "converg.verify.openshift", "0.1.0",
                    "kubernetes.core.k8s_info", ("kubernetes.core.k8s_info",),
                    shared_reads=(IDENTITY,), transport="kubernetes")
PACK = PlatformPack(PLATFORM)
