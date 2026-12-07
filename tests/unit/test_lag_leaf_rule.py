# SPDX-License-Identifier: GPL-3.0-or-later
"""Use the captured LACP system priority to check the actual device row and its owner."""
import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import planning
from test_lag_category import EOS, HOSTVARS, IOS, task
from test_vrf_leaf_rule import labels, sealed, supporting_rows


def priority_plan(platform):
    captured = task(platform, "lacp", {"system": {"priority": 43}})
    return planning.build_plan([captured], HOSTVARS, preservation_enabled=False), "config.system.mac"


@pytest.mark.parametrize("platform", [IOS, EOS])
@pytest.mark.parametrize("state", ["merged", "replaced"])
def test_lacp_system_priority_tracks_the_surviving_value(platform, state):
    first = task(platform, "lacp", {"system": {"priority": 42}}, state)
    second = {**task(platform, "lacp", {"system": {"priority": 43}}, state), "sequence": 2}
    plan = planning.build_plan([first, second], HOSTVARS, preservation_enabled=False)
    assert not plan.problems
    assert labels(plan)[1, "config.system.priority"] == ("unclaimed", "superseded_by_later_task")
    assert labels(plan)[2, "config.system.priority"] == ("verified", None)
    (obligation, row), = supporting_rows(plan, 2, "config.system.priority")
    assert (obligation.peer, obligation.kind, row.field, row.expected.value) == (
        "system", "lag.lacp.system_priority", "system_priority", 43)
    planning.verify_plan(sealed(plan))


def port_plan(platform):
    config = {"name": "Et2", "timer": "normal"} if platform == EOS else {"name": "Po5", "max_bundle": 1}
    captured = task(platform, "lacp_interfaces", [config])
    return planning.build_plan([captured], HOSTVARS, preservation_enabled=False), "config[0].port_priority"


def test_lacp_ports_keep_their_own_device_rows_and_name_empty_entries():
    captured = task(EOS, "lacp_interfaces", [{"name": "Et2", "timer": "normal"}, {"name": "Et3"},
                                             {"name": "Et4", "port_priority": 99}])
    plan = planning.build_plan([captured], HOSTVARS, preservation_enabled=False)
    assert not plan.problems, plan.problems
    assert labels(plan)[1, "config[1].name"] == ("unclaimed", "no_subject_in_scope")
    for path, key, field, value in [("config[0].timer", "Ethernet2", "rate", "slow"),
                                    ("config[2].port_priority", "Ethernet4", "actor_port_priority", 99)]:
        (item, row), = supporting_rows(plan, 1, path)
        assert (item.peer, row.field, row.expected.value) == (key, field, value)
    planning.verify_plan(sealed(plan))


def bundle_plan(platform):
    name, member = ("Po5", "Gi3") if platform == IOS else ("Po6", "Et2")
    config = [{"name": name, "members": [{"member": member, "mode": "active"}]}]
    captured = task(platform, "lag_interfaces", config)
    return planning.build_plan([captured], HOSTVARS, preservation_enabled=False), "config[0].members[1].mode"


@pytest.mark.parametrize("platform", [IOS, EOS])
def test_replacing_a_bundle_checks_every_member_and_the_exact_set(platform):
    name, members = ("Po5", ["Gi3", "Gi4"]) if platform == IOS else ("Po6", ["Et2", "Et3"])
    config = [{"name": name, "members": [{"member": member, "mode": "active"} for member in members]}]
    captured = task(platform, "lag_interfaces", config, "replaced")
    plan = planning.build_plan([captured], HOSTVARS, preservation_enabled=False)
    assert not plan.problems, plan.problems
    rows = supporting_rows(plan, 1, "config[0].name")
    assert sorted(row.field for _, row in rows) == ["bundle", "bundle", "members"]
    for number in (0, 1):
        path = f"config[0].members[{number}].member"
        assert sorted(row.field for _, row in supporting_rows(plan, 1, path)) == ["bundle", "members"]
    planning.verify_plan(sealed(plan))


@pytest.mark.parametrize("platform", [IOS, EOS])
def test_replaced_lacp_port_keeps_the_channel_group(platform):
    member = "Gi3" if platform == IOS else "Et2"
    group = task(platform, "lag_interfaces", [{"name": "Po5", "members": [{"member": member, "mode": "active"}]}])
    port = task(platform, "lacp_interfaces", [{"name": member, "port_priority": 42}], state="replaced")
    plan = planning.build_plan([group, {**port, "sequence": 2}], HOSTVARS, preservation_enabled=False)
    assert not plan.problems, plan.problems
    assert {"lag.member.present", "lag.member.mode", "lag.lacp.port_priority"} <= {o.kind for o in plan.obligations}
    assert labels(plan)[1, "config[0].members[0].member"] == ("verified", None)
    assert labels(plan)[1, "config[0].members[0].mode"] == ("verified", None)
    planning.verify_plan(sealed(plan))
