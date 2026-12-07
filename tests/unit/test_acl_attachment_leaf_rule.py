# SPDX-License-Identifier: GPL-3.0-or-later
"""Trace each ACL attachment selector to the slots it controls."""
from types import SimpleNamespace

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import planning, spool
from test_acl_attachment import EOS, HOSTVARS, IOS, interface, plan_for, task
from test_capture_arguments import make_result
from test_lag_capture import recorder
from test_vrf_leaf_rule import sealed, supporting_rows

__all__ = ["recorder"]


def attachment_plan(platform):
    name = "Gi3" if platform == IOS else "Et2"
    return plan_for(task(platform, [interface(name, ipv4_in="A")])), "config[0].access_groups[1].afi"


@pytest.mark.parametrize("platform", [IOS, EOS])
def test_attachment_family_checks_its_own_written_slots(recorder, platform):
    name = "Gi3" if platform == IOS else "Et2"
    captured = task(platform, [interface(name)])
    args = {"state": "merged", "config": [interface(name, ipv4_in="ONE", ipv4_out="TWO", ipv6_in="THREE")]}
    result = make_result(captured["action"], args, {"changed": True, "invocation": {"module_args": args}})
    result.host = SimpleNamespace(get_name=lambda: captured["host"])
    recorder.v2_playbook_on_task_start(result.task, False)
    recorder.v2_runner_on_ok(result)
    plan = planning.build_plan(spool.read_tasks(spool.require_run()), HOSTVARS, preservation_enabled=False)
    assert not plan.problems, plan.problems
    rows = supporting_rows(plan, 1, "config[0].access_groups[0].afi")
    assert sorted((row.field, row.expected.value) for _, row in rows) == [("ipv4_in", "ONE"), ("ipv4_out", "TWO")]
    (item, row), = supporting_rows(plan, 1, "config[0].access_groups[1].acls[0].direction")
    assert (item.peer, row.field, row.expected.value) == (
        "GigabitEthernet3" if platform == IOS else "Ethernet2", "ipv6_in", "THREE")
    planning.verify_plan(sealed(plan))
