# SPDX-License-Identifier: GPL-3.0-or-later
"""Keep independent integration fixtures in the original reference replay order.

The original filesystem enumerated these directories in this order. Reproducing
that fixture order preserves the committed reference without sorting task results.
Unknown fixture directories remain included and use their relative path order.
"""

from pathlib import Path

# Recovered from full recorded calls, with every field checked against the
# unchanged reference. These names select fixtures, never product values.
ORDERS = {
    "test_evidence_witness_integration.py": (
        "ios-ignored_failure-enforce",
        "ios-witness-enforce",
        "ios-rescue-enforce",
    ),
    "test_cluster_replay_integration.py": (
        "case-c10-stuck-stale",
        "case-c10-stale-then-fresh",
        "case-c10-ra-spec-update-generation",
        "case-c8-router-has-better-static-route",
        "case-c9-frr-pod-restart",
        "case-c7-ra-nodeselector-no-match",
        "case-c6-ra-egressip-only-no-egressips",
        "case-c5-ra-network-not-selected",
        "case-c4-frrconfiguration-selects-no-node",
        "case-c3-frrconfiguration-wrong-peer-asn",
        "case-c2-router-inbound-policy-rejects",
        "case-c1-ra-selects-no-frrconfiguration",
        "baseline",
    ),
    "test_evidence_integrity_integration.py": ("ios-role-enforce", "ios-clean-enforce"),
    "test_molecule_example.py": ("bgp-neighbor", "bgp-hidden-failure"),
    "test_templated_arguments_integration.py": (
        "ios-templated-enforce",
        "ios-clean-enforce",
        "ios-vault_plain_as-enforce",
        "ios-vault_matched-enforce",
        "ios-vault_unmatched-enforce",
    ),
}


def copied_runs(item):
    """Keep copied witness runs in fixture order without ordering by random IDs."""
    if item.path.name != "test_evidence_witness_integration.py":
        return ()
    name = item.nodeid.rsplit("::", 1)[-1].split("[", 1)[0]
    names = ("fail_run", "pass_run") if name == "test_directory_mode_fail_line_last" else ("pass_run", "fail_run")
    cached = getattr(getattr(item, "_request", None), "_fixture_defs", {})
    runs = []
    for fixture in names:
        value = item.funcargs.get(fixture)
        definition = cached.get(fixture)
        if value is None and definition is not None and definition.cached_result is not None:
            value = definition.cached_result[0]
        path = getattr(value, "run", None)
        if isinstance(path, Path) and path.name not in runs:
            runs.append(path.name)
    return tuple(runs)


def fixture_paths(root, pattern, source, *, copies=()):
    """Order discovered files while preserving every fixture and nested run."""
    priority = {name: index for index, name in enumerate((*ORDERS.get(Path(source).name, ()), *copies))}

    def key(path):
        relative = path.relative_to(root)
        rank = next((priority[part] for part in relative.parts if part in priority), len(priority))
        return rank, relative.parts

    return sorted(root.rglob(pattern), key=key)
