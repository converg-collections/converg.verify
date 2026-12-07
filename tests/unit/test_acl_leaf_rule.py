# SPDX-License-Identifier: GPL-3.0-or-later
"""A mixed sequence needs the device row for each written sequence number."""
from dataclasses import replace

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import proof
from test_acl_category import EOS, IOS, deny, permit, plan_for, task
from test_vrf_leaf_rule import supporting_rows


def list_plan(platform):
    return plan_for(task(platform, [permit(), deny(20)], state='replaced')), "config[0].acls[0].aces[2].grant"


@pytest.mark.parametrize("platform", [IOS, EOS])
def test_mixed_exact_list_requires_both_device_checks(platform):
    plan, _ = list_plan(platform)
    leaf = "config[0].acls[0].aces[1].sequence"
    supports = supporting_rows(plan, 1, leaf)
    assert {row.field for _, row in supports} == {"entries_without_sequence", "sequence_positions"}
    for _, excluded in supports:
        obligations = [replace(item, rows=tuple(row for row in item.rows if row is not excluded))
                       for item in plan.obligations]
        _, problems = proof.resolve(plan.proof, obligations)
        assert any(leaf in problem for problem in problems)
