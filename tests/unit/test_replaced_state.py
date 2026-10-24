"""replaced executes with assignment and default rows; each adapter owns its states."""
from dataclasses import replace

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import (
    adapters,
    bindings,
    categories,
    classify,
    coverage,
    engine,
    planning,
)
from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
from ansible_collections.converg.verify.plugins.plugin_utils.packs import ios
from ansible_collections.converg.verify.plugins.plugin_utils.records import CapturedTask, Obligation
from test_contract import declaration, fact, probe_binding, subject

CELL = c.Cell((("partition", "one"),))
REPLACING = "cisco.ios.ios_probe_replacing"
MERGING = "cisco.ios.ios_probe_merging"


def boolean(value):
    return type(value) is bool


def probe_category():
    attributes = (
        c.Attribute("enabled", c.Kind.SCALAR, boolean, "boolean",
                    (c.DefaultFill(ios.PLATFORM.platform, True, "probe platform default"),)),
        c.Attribute("mtu", c.Kind.SCALAR, lambda v: type(v) is int, "integer"),
        c.Attribute("members", c.Kind.SET, lambda v: isinstance(v, frozenset), "set"),
        c.Attribute("settings", c.Kind.MAP, lambda v: isinstance(v, dict), "map"),
        c.Attribute("entries", c.Kind.SEQUENCE, lambda v: isinstance(v, tuple), "sequence"),
        c.Attribute("present", c.Kind.PRESENCE, boolean, "boolean"),
    )

    def rows(obligation):
        # A DEFAULT assertion maps like an ASSERTED one, with the default value.
        return tuple(c.Row(obligation.subject, "configured", c.Equals(value), c.Polarity(polarity),
                           "point", "point", "probe.read / configured")
                     for value, polarity in (obligation.expected["enabled"],))

    def omega(intents):
        return [Obligation(f"probe-{item.peer}", item.device, "probe.enabled", item.peer,
                           {"enabled": (item.get("enabled"), next(
                               a.polarity.value for a in item.assertions if a.attribute == "enabled"))},
                           cell=item.cell, category="probe", rows=())
                for item in intents if any(a.attribute == "enabled" for a in item.assertions)]

    return replace(declaration(), attributes=attributes, rows=rows, omega=omega,
                   kinds=(c.ClaimKind("probe.enabled", ("probe.read",)),))


def probe_binding_for(category, platform=ios.PLATFORM.platform, adapters_by_action=None):
    base = probe_binding()
    return replace(base, platform=platform, admissions=tuple(
        replace(base.admissions[0], attribute=a.name) for a in category.attributes),
        adapters=adapters_by_action or {})


class ProbeAdapter:
    platform = ios.PLATFORM.platform
    claimed_fields = ("config.key", "config.values", "state")
    argspec_module = "unused"
    argspec_class = "unused"

    def __init__(self, action, category, states, state_reasons=None):
        self.action = action
        self.category = category
        self.states = frozenset(states)
        self.state_reasons = state_reasons or {}

    def invalid_fields(self, fields):
        return ()

    def supports(self, fields):
        # Deliberately no state check: classification alone must refuse a state.
        return True

    def subject_keys(self, device, fields):
        return (c.SubjectKey(device, CELL, fields["key"]),)

    def to_assertions(self, device, fields, binding):
        values = {name: (frozenset(value) if name == "members" else
                         tuple(value) if name == "entries" else
                         dict(value) if name == "settings" else value)
                  for name, value in fields["values"].items()}
        return [engine.assert_named(self.category, binding, c.SubjectKey(device, CELL, fields["key"]),
                                    {"present": True, **values}, fields["state"])]


@pytest.fixture
def probe(monkeypatch):
    category = probe_category()
    replacing = ProbeAdapter(REPLACING, category, {"merged", "replaced"})
    merging = ProbeAdapter(MERGING, category, {"merged"}, {"replaced": "The probe needs a stronger read."})
    binding = probe_binding_for(category, adapters_by_action={REPLACING: replacing, MERGING: merging})
    monkeypatch.setitem(categories.REGISTRY, category.name, category)
    monkeypatch.setitem(bindings.REGISTRY, (binding.category, binding.platform), binding)
    monkeypatch.setitem(adapters._ADAPTERS, REPLACING, replacing)
    monkeypatch.setitem(adapters._ADAPTERS, MERGING, merging)
    return category, binding


def task(sequence, action, state, values, key="k1"):
    fields = {"key": key, "values": values, "state": state,
              "leaf_paths": ("config.key", "config.values", "state")}
    return {"sequence": sequence, "action": action, "host": "ios-01", "task_name": f"probe {sequence}",
            "fields": fields, "changed": True}


HOSTVARS = {"ios-01": {"ansible_network_os": "cisco.ios.ios"}}


def composed(category, binding, *expressions):
    items = [engine.assert_named(category, binding, subject(), values, state, sources=(number,))
             for number, (state, values) in enumerate(expressions, 1)]
    result, = engine.compose(category, items, {binding.platform: binding})
    return result


def test_replaced_assigns_every_collection_kind_and_merged_composes_onto_it():
    category = probe_category()
    binding = probe_binding_for(category, platform="platform")
    first = {"members": frozenset({"a"}), "settings": {"keep": 1, "swap": 2}, "entries": ("x",)}
    second = {"members": frozenset({"b"}), "settings": {"swap": 3}, "entries": ("y",)}
    assigned = composed(category, binding, ("merged", first), ("replaced", second))
    assert assigned.get("members") == frozenset({"b"})
    assert assigned.get("settings") == {"swap": 3}
    assert assigned.get("entries") == ("y",)
    assert assigned.state == "replaced" and assigned.sources == (1, 2)
    unioned = composed(category, binding, ("replaced", second), ("merged", first))
    assert unioned.get("members") == frozenset({"a", "b"})
    assert unioned.get("settings") == {"keep": 1, "swap": 2}
    assert unioned.get("entries") == ("y", "x")
    assert unioned.state == "replaced"
    merged = composed(category, binding, ("merged", first), ("merged", second))
    assert merged.get("members") == frozenset({"a", "b"}) and merged.state == "merged"
    assert "state" not in merged.to_dict() and assigned.to_dict()["state"] == "replaced"


def test_replaced_unnamed_attribute_becomes_a_default_row_from_the_platform_fill(probe):
    tasks = [task(1, REPLACING, "merged", {"enabled": False, "mtu": 1500}),
             task(2, REPLACING, "replaced", {"members": ["b"], "settings": {"swap": 3}, "entries": ["y"]})]
    plan = planning.build_plan(tasks, HOSTVARS)
    assert not plan.problems
    intent, = plan.intents
    assert intent.state == "replaced"
    enabled = next(a for a in intent.assertions if a.attribute == "enabled")
    assert (enabled.value, enabled.polarity) == (True, c.Polarity.DEFAULT)
    assert "mtu" not in {a.attribute for a in intent.assertions}
    obligation, = plan.obligations
    row, = probe[0].rows(obligation)
    assert (row.expected, row.polarity) == (c.Equals(True), c.Polarity.DEFAULT)
    record = c.FactRecord(row.subject, declaration().fields, {"configured": True, "healthy": True, "age": 1})
    assert engine.evaluate_row(row, record).status is c.RowStatus.PROVEN
    assert engine.evaluate_row(row, replace(record, values={**record.values, "configured": False})
                               ).status is c.RowStatus.REFUTED


def test_attribute_with_no_platform_default_is_named_coverage_under_replaced(probe):
    named = {"members": ["b"], "settings": {"swap": 3}, "entries": ["y"]}
    plan = planning.build_plan([task(1, REPLACING, "replaced", named)], HOSTVARS)
    coverage.validate(plan.coverage)
    gaps = [item for item in plan.coverage if item["reason"] == "no_platform_default"]
    assert gaps == [{"sequence": 1, "device": "ios-01", "action": REPLACING, "path": "mtu",
                     "disposition": "unclaimed", "reason": "no_platform_default"}]
    assert not [item for item in planning.build_plan([task(1, REPLACING, "merged", named)],
                                                     HOSTVARS).coverage
                if item["reason"] == "no_platform_default"]


def test_classification_reads_the_adapters_own_states(probe):
    network = planning.network_hosts(HOSTVARS)
    accepted = classify.classify(planning.captured_task(task(1, REPLACING, "replaced", {"mtu": 1})), network)
    assert accepted.klass == classify.SUPPORTED_CONFIG
    refused = classify.classify(planning.captured_task(task(1, MERGING, "replaced", {"mtu": 1})), network)
    assert (refused.klass, refused.availability_reason) == (classify.UNSUPPORTED, "unsupported_state")
    assert refused.reason.endswith(
        "used state 'replaced', which converg does not support. Supported states are merged. "
        "The probe needs a stronger read.")
    for state in ("overridden", "deleted"):
        result = classify.classify(planning.captured_task(task(1, REPLACING, state, {"mtu": 1})), network)
        assert result.availability_reason == "unsupported_state"
    assert adapters.supported_states() >= {"merged", "replaced"}


@pytest.mark.parametrize("action", ["cisco.ios.ios_bgp_global", "arista.eos.eos_bgp_global"])
def test_bgp_refuses_deleted_with_its_reason(action):
    adapter = adapters.for_action(action)
    assert adapter.states == frozenset({"merged", "replaced"})
    host = "ios-01" if ".ios." in action else "eos-01"
    record = CapturedTask(sequence=1, action=action, host=host,
                          fields={"state": "deleted", "neighbors": [], "shape": ()})
    result = classify.classify(record, {"ios-01": "cisco.ios.ios", "eos-01": "arista.eos.eos"})
    assert result.availability_reason == "unsupported_state"
    assert result.reason.endswith(
        "Supported states are merged, replaced. The module keeps the router bgp process and removes "
        "neighbors in a way that differs by platform and by what the task names; converg does not "
        "claim it yet.")


def test_default_gaps_are_empty_outside_replaced():
    category = probe_category()
    binding = probe_binding_for(category, platform="platform")
    item = engine.assert_named(category, binding, subject(), {"present": True})
    assert engine.default_gaps(category, item) == ()
    assert engine.default_gaps(category, replace(item, state="replaced")) == (
        "enabled", "mtu", "members", "settings", "entries")
    assert fact().values["configured"] is True


def test_stored_intent_state_must_be_an_admitted_non_default_state():
    from ansible_collections.converg.verify.plugins.plugin_utils import artifact
    from test_seal_logic import HOSTVARS as BGP_HOSTS
    from test_seal_logic import bgp_task

    plan = planning.build_plan([bgp_task(1, "ios-01", "10.100.0.2", "65002", "65001")], BGP_HOSTS)
    stored = plan.intents[0].to_dict()
    assert "state" not in stored
    artifact._validate_intent(stored, 0)
    artifact._validate_intent({**stored, "state": "replaced"}, 0)
    for state in ("overridden", "deleted"):
        artifact._validate_intent({**stored, "state": state}, 0)
    for state in ("merged", "purged", 1):
        with pytest.raises(artifact.ArtifactError, match="admitted resource state"):
            artifact._validate_intent({**stored, "state": state}, 0)


def block_probe():
    return replace(probe_category(), cells=("vrf", "afi"))


def block_item(category, binding, key, sequence, *, vrf="a", afi="ipv4", device="device",
               state="merged", values=None, **kwargs):
    cell = c.Cell((("vrf", vrf), ("afi", afi)))
    return engine.assert_named(category, binding, c.SubjectKey(device, cell, key),
                               {"present": True} if values is None else values,
                               state, (sequence,), **kwargs)


@pytest.mark.parametrize("dimensions,kept", [(("vrf",), {"X", "Z"}), ((), {"X"})])
def test_block_rewrite_retires_only_unnamed_subjects_inside_its_dimensions(dimensions, kept):
    category = block_probe()
    binding = probe_binding_for(category)
    items = [block_item(category, binding, "X", 1), block_item(category, binding, "Y", 1),
             block_item(category, binding, "Z", 1, vrf="b"),
             block_item(category, binding, "Y", 1, device="other"),
             block_item(category, binding, "X", 2, state="replaced", block=dimensions)]
    result = engine.compose(category, items, {binding.platform: binding})
    assert {item.peer for item in result if item.device == "device"} == kept
    assert next(item for item in result if item.device == "other").sources == (1,)
    rewritten = next(item for item in result if item.peer == "X")
    assert rewritten.state == "replaced" and rewritten.block == dimensions


def test_block_rewrite_gathers_all_named_subjects_before_retiring():
    category = block_probe()
    binding = probe_binding_for(category)
    items = [block_item(category, binding, "X", 1), block_item(category, binding, "Y", 1),
             block_item(category, binding, "X", 2, state="replaced", block=()),
             block_item(category, binding, "Y", 2, state="replaced", block=())]
    result = engine.compose(category, items, {binding.platform: binding})
    assert [(item.peer, item.sources) for item in result] == [("X", (1, 2)), ("Y", (1, 2))]


def test_later_merged_recreation_is_fresh_and_conflicts_name_its_source():
    category = block_probe()
    category = replace(category, attributes=tuple(replace(spec, reject_conflict=True)
                       if spec.name == "enabled" else spec for spec in category.attributes))
    binding = probe_binding_for(category)
    items = [block_item(category, binding, "Y", 1, values={"enabled": True}),
             block_item(category, binding, "X", 2, state="replaced", block=("vrf",)),
             block_item(category, binding, "Y", 3, values={"enabled": False})]
    result = engine.compose(category, items, {binding.platform: binding})
    fresh = next(item for item in result if item.peer == "Y")
    assert (fresh.state, fresh.sources, fresh.block, fresh.enabled) == ("merged", (3,), None, False)
    items.append(block_item(category, binding, "Y", 4, values={"enabled": True}))
    with pytest.raises(engine.CompositionConflict, match="sequences 3 and 4"):
        engine.compose(category, items, {binding.platform: binding})


def test_retirement_drops_the_earlier_deletion_history():
    category = block_probe()
    category = replace(category, attributes=(*category.attributes,
                       c.Attribute("history", c.Kind.SEQUENCE, lambda value: isinstance(value, tuple), "history")),
                       deletion_context=frozenset({"enabled"}), deletion_history="history")
    binding = probe_binding_for(category)
    items = [block_item(category, binding, "Y", 1, values={"enabled": True}),
             block_item(category, binding, "X", 2, state="replaced", block=()),
             block_item(category, binding, "Y", 3, values={"enabled": False}),
             block_item(category, binding, "Y", 4, state="deleted")]
    result = engine.compose(category, items, {binding.platform: binding})
    assert next(item for item in result if item.peer == "Y").get("history") == ({"enabled": False},)


@pytest.mark.parametrize("state,dimensions", [
    ("merged", ("vrf",)), ("deleted", ()), ("replaced", ("missing",)),
    ("replaced", ("vrf", "vrf")), ("replaced", ["vrf"]), ("replaced", (1,)),
])
def test_block_expression_rejects_wrong_state_or_dimensions(state, dimensions):
    category = block_probe()
    with pytest.raises(ValueError, match="block"):
        block_item(category, probe_binding_for(category), "X", 1, state=state, block=dimensions)


def test_empty_key_needs_declared_block_attributes():
    category = block_probe()
    binding = probe_binding_for(category)
    with pytest.raises(ValueError, match="key"):
        block_item(category, binding, "", 1, values={})
    category = replace(category, block_attributes=frozenset({"present"}))
    item = block_item(category, binding, "", 1)
    assert item.peer == "" and item.present is True
    with pytest.raises(ValueError, match="block attributes"):
        block_item(category, binding, "", 1, values={"enabled": True})
    with pytest.raises(ValueError, match="block attributes"):
        replace(category, block_attributes=frozenset({"missing"}))


def test_composed_block_survives_a_narrow_replacement_and_ends_with_deletion():
    category = block_probe()
    binding = probe_binding_for(category)
    rewritten = block_item(category, binding, "X", 1, state="replaced", block=("vrf",))
    narrow = block_item(category, binding, "X", 2, state="replaced", resets={"enabled"},
                        values={"enabled": True})
    result, = engine.compose(category, [rewritten, narrow], {binding.platform: binding})
    assert result.block == ("vrf",)
    result, = engine.compose(category, [rewritten, narrow, block_item(category, binding, "X", 3)],
                              {binding.platform: binding})
    assert result.block == ("vrf",)
    result, = engine.compose(category, [rewritten, block_item(category, binding, "X", 2, state="deleted")],
                              {binding.platform: binding})
    assert result.block is None
