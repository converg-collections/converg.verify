"""SYNTHETIC probes for the three defects in the held work identified in the review.

These are supplemental probes, not tests claimed to belong to the held commits.
No command output is invented. They exercise intake, composition and selection.
"""

from types import SimpleNamespace


def snapshot():
    from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
    from ansible_collections.converg.verify.plugins.plugin_utils import engine, planning
    from ansible_collections.converg.verify.plugins.plugin_utils.categories import vrf
    from test_seal_logic import HOSTVARS
    from test_vrf_categories import global_args, task

    records = [
        task("ios", "vrf_global", global_args("ios", "CV_A", rd="65001:101")),
        {
            **task("ios", "vrf_global", {**global_args("ios", "CV_A"), "state": "overridden"}),
            "sequence": 2,
        },
    ]
    plan = planning.build_plan(records, HOSTVARS)
    named = next(item for item in plan.intents if item.peer == "CV_A")
    results = {
        "C2": {"inputs": records, "retained_rd": named.get("rd"), "obligations": plan.obligations}
    }
    record = task("ios", "vrf_interfaces", {"state": "deleted", "config": []})
    plan = planning.build_plan([record], HOSTVARS)
    row = next(row for item in plan.obligations for row in item.rows if isinstance(row, c.SetRow))
    category = vrf.CATEGORIES["vrf_interface"]
    before = c.FamilyFacts(
        (
            c.FactRecord(
                c.SubjectKey("ios-01", c.Cell(), "Loopback101"),
                category.fields,
                {"vrf": "CV_A"},
                unreadable=frozenset(
                    field.name for field in category.fields if field.name != "vrf"
                ),
            ),
        )
    )
    current = c.FamilyFacts(())
    index = SimpleNamespace(baseline_family=lambda *args: before)
    outcome = engine.evaluate_set_row(row, current, index, category=category)
    results["C5"] = {
        "inputs": [record],
        "baseline_members": ["Loopback101"],
        "current_members": [],
        "selected_members": len(
            vrf.select_removal_scope(row.scope.selection, current, baseline=before)
        ),
        "row": row,
        "outcome": outcome,
    }
    try:
        from test_acl_removal import plan_for
    except ImportError:
        return results
    from test_acl_category import EOS, permit
    from test_acl_category import task as acl_task

    deleted = acl_task(EOS, [permit(10)], state="deleted")
    replacement = acl_task(EOS, [{"line": "unsupported fixture line"}], state="replaced")
    composed = plan_for(deleted, replacement)
    results["C1"] = {
        "inputs": [deleted, replacement],
        "removed_entries": [item.get("removed_entries") for item in composed.intents],
        "removal_obligations": [o.kind for o in composed.obligations if "absent" in o.kind],
        "obligations": composed.obligations,
    }
    return results
