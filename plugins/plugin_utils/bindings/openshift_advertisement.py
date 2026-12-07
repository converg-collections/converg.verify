# SPDX-License-Identifier: GPL-3.0-or-later
"""Declared cluster reads and their typed evidence schemas."""

from functools import partial

from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
from ansible_collections.converg.verify.plugins.plugin_utils.categories.advertisement import (
    ATTRIBUTES,
    CELL,
    READ_NAMES,
)
from ansible_collections.converg.verify.plugins.plugin_utils.packs import cluster_projection as p
from ansible_collections.converg.verify.plugins.plugin_utils.packs.openshift import PLATFORM

PATHS = (
    "/apis/k8s.ovn.org/v1/routeadvertisements",
    "/apis/frrk8s.metallb.io/v1beta1/namespaces/openshift-frr-k8s/frrconfigurations",
    "/apis/frrk8s.metallb.io/v1beta1/frrnodestates",
    "/apis/frrk8s.metallb.io/v1beta1/namespaces/openshift-frr-k8s/bgpsessionstates",
    "/api/v1/nodes",
)
READS = tuple(
    c.Read(
        "advertisement." + kind,
        CELL,
        "LIST " + path,
        partial(p.parse, kind=kind),
        True,
        enumerates=True,
        key_domain=lambda key: isinstance(key, str) and p.NAME.fullmatch(key) is not None,
        schema=partial(p.validate, kind=kind),
    )
    for kind, path in zip(READ_NAMES, PATHS)
)
ADMISSIONS = tuple(
    c.Admission(
        attribute.name,
        "uid"
        if attribute.name == "uid"
        else "generation"
        if attribute.name in ("generation", "minimum_generation")
        else "present"
        if attribute.name == "present"
        else "configuration",
        "projected object state read through the cluster API",
        "cluster configuration mismatch",
        "LIST RouteAdvertisements and FRRConfiguration",
    )
    for attribute in ATTRIBUTES
)
from ansible_collections.converg.verify.plugins.plugin_utils.bindings.k8s_intake import ADAPTERS

BINDING = c.Binding("advertisement", PLATFORM.platform, READS, ADMISSIONS, ADAPTERS)
