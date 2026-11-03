"""Small synthetic inputs expose the known output defects without changing them."""

from dataclasses import replace
from types import SimpleNamespace
from unittest.mock import patch


def snapshot():
    from ansible_collections.converg.verify.plugins.plugin_utils import (
        adapters,
        adapting,
        bindings,
        classify,
        engine,
        planning,
    )
    from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
    from ansible_collections.converg.verify.plugins.plugin_utils.records import CapturedTask
    from test_contract import declaration, probe_binding, subject
    from test_seal_logic import HOSTVARS, bgp_task

    category = declaration()
    binding = probe_binding()
    admission = replace(binding.admissions[0], negative_fixture="does-not-exist.txt")
    negative = engine.validate_admission(category, binding, admission)
    eos = adapters.for_action("arista.eos.eos_acls")
    arguments = {
        "state": "merged",
        "config": [{"afi": "ipv4", "acls": [{"name": "CONVERG_ACL_V4", "aces": []}]}],
    }
    intake = adapting.task_module_arguments(eos, arguments)
    vrf = adapters.for_action("arista.eos.eos_vrf")
    written = {"aggregate": [{"name": "CV_A", "state": "present"}], "state": "present"}
    fields = vrf.extract(written)
    task = CapturedTask(1, vrf.action, "eos-01", fields=fields)
    result = classify.classify(task, {"eos-01": vrf.platform})
    # The absent claim needs probe.read; another kind's read does not enumerate.
    platform = "cisco.ios.ios"
    category = replace(
        category, kinds=(*category.kinds, c.ClaimKind("probe.other", ("probe.other",)))
    )
    binding = replace(
        binding,
        platform=platform,
        reads=(*binding.reads, replace(binding.reads[0], read_id="probe.other", enumerates=False)),
    )
    adapter = SimpleNamespace(
        category=category,
        platform=platform,
        states={"deleted"},
        invalid_fields=lambda fields: (),
        supports=lambda fields: True,
        subject_keys=lambda host, fields: (subject(),),
        claimed_fields=("state",),
        to_assertions=lambda host, fields, bound: [
            engine.assert_named(category, bound, subject(), {"present": True}, state="deleted")
        ],
    )
    with (
        patch.dict(adapters._ADAPTERS, {"test.probe": adapter}),
        patch.dict(bindings.REGISTRY, {("probe", platform): binding}),
    ):
        absence = classify.classify(
            CapturedTask(1, "test.probe", "device", fields={"state": "deleted"}),
            {"device": platform},
        )
    tasks = [
        bgp_task(1, "ios-01", "10.100.0.2", "65002", "65001"),
        bgp_task(2, "ios-01", "10.100.0.2", "65003", "65001"),
    ]
    return {
        "provenance": "SYNTHETIC",
        "negative_fixture": {"accepted_ceiling": negative},
        "family_facts": {"enumerated": c.FamilyFacts(()).enumerated},
        "absence_read_union": absence,
        "eos_acl_live_intake": {"arguments_available": intake is not None},
        "coverage": {
            "aggregate_state": classify.coverage_for(task, result),
            "empty_fields": vrf.extract({"aggregate": [], "name": None, "state": "present"}),
        },
        "core_conflict": planning.build_plan(tasks, HOSTVARS).problems,
        "rows": [o.to_dict() for o in planning.build_plan(tasks[:1], HOSTVARS).obligations],
    }
