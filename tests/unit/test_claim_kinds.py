"""Claim kinds declare every read they need; categories declare keys, values and preservation."""
from dataclasses import replace
from types import SimpleNamespace

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import (
    bindings,
    categories,
    engine,
    obligations,
    packs,
    planning,
    verdict,
)
from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp
from ansible_collections.converg.verify.plugins.plugin_utils.facts import CellFacts, FactIndex
from ansible_collections.converg.verify.plugins.plugin_utils.packs import ios
from ansible_collections.converg.verify.plugins.plugin_utils.packs.base import PackError
from ansible_collections.converg.verify.plugins.plugin_utils.records import (
    Acquisition,
    Obligation,
    Observation,
    ReadInstance,
)
from derived_gate import probe_task
from read_fixtures import timing
from test_contract import declaration, probe_binding, subject
from test_fact_index import value
from test_seal_logic import HOSTVARS, bgp_task

IOS = ios.PLATFORM.platform
FIELDS = (c.FactField("key", c.Role.KEY, lambda v: isinstance(v, str)),
          c.FactField("present", c.Role.CONFIG, lambda v: v is True),
          c.FactField("up", c.Role.STATE, values={True, False}, optional=True))


def test_bgp_kinds_derive_temporal_kinds_and_vocabulary():
    assert bgp.CATEGORY.temporal_kinds == {
        bgp.SESSION_ESTABLISHED, bgp.SESSION_ADMIN_DOWN, bgp.SESSION_NOT_ESTABLISHED}
    assert dict(bgp.CATEGORY.vocabulary) == {bgp.SESSION_ADMIN_DOWN: (
        "administrative shutdown evidence is missing; "
        "cannot distinguish shutdown from connection failure"),
        bgp.NEIGHBOR_UNNAMED_ABSENT: "the router bgp configuration",
        "bgp.vrf.unnamed_absent": "the router bgp configuration",
        bgp.NEIGHBOR_NO_SHUTDOWN_LINE: "the router bgp configuration"}
    assert {kind.name for kind in bgp.KINDS} == {
        bgp.PROCESS_PRESENT, bgp.NEIGHBOR_CONFIGURED, bgp.NEIGHBOR_ABSENT, bgp.NEIGHBOR_ACTIVATED, bgp.NEIGHBOR_NOT_ACTIVATED,
        bgp.SESSION_ESTABLISHED, bgp.SESSION_ADMIN_DOWN, bgp.SESSION_NOT_ESTABLISHED, bgp.NEIGHBOR_UNNAMED_ABSENT, "bgp.vrf.unnamed_absent",
        bgp.NEIGHBOR_NO_SHUTDOWN_LINE}
    assert {kind.name: kind.reads for kind in bgp.KINDS if kind.reads != ("bgp.summary",)} == {
        bgp.NEIGHBOR_UNNAMED_ABSENT: (bgp.CONFIG_READ,), "bgp.vrf.unnamed_absent": (bgp.CONFIG_READ,),
        bgp.NEIGHBOR_NO_SHUTDOWN_LINE: (bgp.CONFIG_READ,)}
    with pytest.raises(ValueError, match="declares no claim kind"):
        bgp.CATEGORY.kind("bgp.unknown")
    with pytest.raises(ValueError, match="claim kind twice"):
        replace(bgp.CATEGORY, kinds=(*bgp.KINDS, bgp.KINDS[0]))


def test_derivation_refuses_a_kind_the_category_does_not_declare(monkeypatch):
    def omega(intents):
        return [replace(item, kind="bgp.session.guessed") for item in bgp.omega(intents)]

    monkeypatch.setitem(categories.REGISTRY, "bgp", replace(bgp.CATEGORY, omega=omega))
    with pytest.raises(obligations.UndeclaredClaimKind, match="bgp.session.guessed"):
        obligations.derive(planning.build_plan(
            [bgp_task(1, "ios-01", "10.100.0.2", "65002", "65001")], HOSTVARS).intents)
    plan = planning.build_plan([bgp_task(1, "ios-01", "10.100.0.2", "65002", "65001")], HOSTVARS)
    assert plan.problems and plan.problems[0][0] == "INTEGRITY_FAILED"
    assert "does not declare" in plan.problems[0][1]


def test_registry_refuses_a_kind_outside_its_category_prefix():
    other = replace(declaration(), kinds=(c.ClaimKind("other.thing", ("probe.read",)),))
    with pytest.raises(ValueError, match="'other.thing' must start with its category's prefix"):
        categories._build_registry([SimpleNamespace(CATEGORY=other)])
    assert categories._build_registry([SimpleNamespace(CATEGORY=declaration())])["probe"].name == "probe"


def test_registry_refuses_a_kind_naming_an_undeclared_read():
    nowhere = replace(declaration(), kinds=(c.ClaimKind("probe.x", ("nowhere.read",)),))
    with pytest.raises(ValueError, match="'nowhere.read', which no binding declares"):
        bindings._check_kind_reads({"probe": nowhere}, bindings.REGISTRY)
    for read_id in ("bgp.summary", "platform.clock"):
        named = replace(declaration(), kinds=(c.ClaimKind("probe.x", (read_id,)),))
        bindings._check_kind_reads({"probe": named}, bindings.REGISTRY)


def test_a_read_without_its_own_key_domain_takes_its_category_domain(monkeypatch):
    category = replace(declaration(), key_domain=lambda key: key.startswith("k"))
    monkeypatch.setitem(categories.REGISTRY, "probe", category)
    own = c.Read("probe.own", bgp.CELL, "show own", lambda raw: {}, True, enumerates=True)
    wide = c.Read("probe.wide", bgp.CELL, "show wide", lambda raw: {}, True,
                  key_domain=lambda key: bool(key), enumerates=True)
    registry = {("probe", IOS): replace(probe_binding(), platform=IOS, reads=(own, wide))}
    bindings._build_read_registry(registry)
    assert own.key_domain is category.key_domain
    assert wide.key_domain("any printed name")
    parsed = c.ParseResult({}, (c.Unreadable("zz", None, "unknown_word", "zz", "probe"),))
    with pytest.raises(PackError, match="key in the read domain"):
        replace(own, parse=lambda raw: parsed).parse("raw")
    assert replace(wide, parse=lambda raw: parsed).parse("raw").unreadable


def test_subject_key_outside_the_category_domain_is_refused():
    category = replace(declaration(), key_domain=lambda key: key == "key")
    engine.assert_named(category, probe_binding(), subject(), {"enabled": True})
    other = replace(subject(), key="other")
    with pytest.raises(ValueError, match="outside the probe key domain"):
        engine.assert_named(category, probe_binding(), other, {"enabled": True})
    binding = bindings.get("bgp", IOS)
    with pytest.raises(ValueError, match="outside the bgp key domain"):
        engine.assert_named(bgp.CATEGORY, binding, c.SubjectKey("ios-01", bgp.CELL, "10.0.0.01"),
                            {"present": True})


def test_fact_values_are_the_only_source_of_the_domain():
    field = c.FactField("state", c.Role.STATE, values={"up", "down", 1})
    assert field.values == frozenset({"up", "down", 1})
    assert field.domain("up") and not field.domain("sideways") and not field.domain(True)
    record = c.FactRecord(subject(), (field,), {"state": "up"})
    assert record.values["state"] == "up"
    with pytest.raises(ValueError, match="invalid fact field state"):
        c.FactRecord(subject(), (field,), {"state": "sideways"})
    with pytest.raises(ValueError, match="declares values and a domain"):
        c.FactField("state", c.Role.STATE, lambda v: True, values={"up"})
    with pytest.raises(ValueError, match="no domain or values"):
        c.FactField("state", c.Role.STATE)
    assert replace(field, optional=True).domain("down")


def two_read_category(decode):
    return replace(declaration(), name="probe", cells=bgp.CATEGORY.cells, fields=FIELDS,
                   kinds=(c.ClaimKind("probe.joined", ("probe.own", "bgp.summary")),),
                   decode=decode, rows=lambda obligation: ())


@pytest.fixture
def joined(monkeypatch):
    own = c.Read("probe.own", bgp.CELL, "show probe own", lambda raw: {}, True,
                 key_domain=lambda key: bool(key), enumerates=True)
    binding = c.Binding("probe", IOS, (own,), (), {})
    monkeypatch.setitem(bindings.REGISTRY, ("probe", IOS), binding)
    item = Obligation("1" * 16, "ios-01", "probe.joined", "Gi1", {}, cell=bgp.CELL, category="probe")

    def install(decode):
        monkeypatch.setitem(categories.REGISTRY, "probe", two_read_category(decode))

    return item, install


def observed(instance, current):
    pack = packs.for_platform(IOS)
    return Observation(instance.read, instance.device, pack.name, pack.version,
                       (Acquisition(0, current, timing()),))


def test_a_kind_seals_every_read_it_names_and_the_index_waits_for_all(joined, monkeypatch):
    item, install = joined
    seen = []

    def decode(device, values, cell, *, unreadable):
        seen.append((set(values), {read_id: parts for read_id, parts in unreadable.items() if parts}))
        return c.FamilyFacts((c.FactRecord(c.SubjectKey(device, cell, "Gi1"), FIELDS,
                                           {"key": "Gi1", "present": True, "up": True}),))

    install(decode)
    monkeypatch.setattr(obligations, "derive", lambda intents: [item])
    plan = planning.build_plan([probe_task(monkeypatch, "ios-01", IOS)], HOSTVARS)
    assert not plan.problems
    sealed, = plan.obligations
    assert [next(r.read_id for r in plan.reads if r.read == ref) for ref in sealed.reads] == [
        "probe.own", "bgp.summary"]
    own, summary = (next(r for r in plan.reads if r.read == ref) for ref in sealed.reads)
    assert (own.command, summary.command) == (
        "show probe own", bindings.read_for(IOS, "bgp.summary", bgp.CELL).command)
    assert FactIndex(plan.reads, [observed(own, {"Gi1": {}})], [sealed]).history(sealed) == ()
    part = c.Unreadable("10.100.0.2", frozenset({"state"}), "unknown_word", "Opaque", "P-probe")
    index = FactIndex(plan.reads, [observed(own, {"Gi1": {}}),
                                   observed(summary, c.ParseResult(value(), (part,)))], [sealed])
    entry, = index.history(sealed)
    assert entry.error is None
    # The consumed part reaches the decoder and is never attached by key to a probe record.
    assert seen[-1] == ({"probe.own", "bgp.summary"}, {"bgp.summary": (part,)})
    assert [fact.subject.key for fact in entry.family.records] == ["Gi1"]
    assert index.read_for(sealed, summary.read) is bindings.read_for(IOS, "bgp.summary", bgp.CELL)


def test_a_consumed_partial_read_still_needs_an_unreadable_aware_decoder(joined):
    item, install = joined
    install(lambda device, values, cell: c.FamilyFacts(()))
    own = ReadInstance.create("ios-01", IOS, "probe.own", bgp.CELL, {}, "show probe own")
    summary = ReadInstance.create("ios-01", IOS, "bgp.summary", bgp.CELL, {},
                                  bindings.read_for(IOS, "bgp.summary", bgp.CELL).command)
    item = replace(item, reads=(own.read, summary.read))
    part = c.Unreadable("10.100.0.2", None, "unknown_word", "Opaque", "P-probe")
    index = FactIndex([own, summary], [observed(own, {}), observed(summary, c.ParseResult(value(), (part,)))],
                      [item])
    entry, = index.history(item)
    assert isinstance(entry.error, TypeError)
    assert "unreadable-aware decoder" in str(entry.error)


def test_parts_attach_to_the_category_whose_kinds_name_the_read_and_whose_binding_declares_it(monkeypatch):
    # The category name is not the read id's prefix, as when several categories share reads.
    table = c.Read("probe.table", bgp.CELL, "show probe table", lambda raw: {}, True,
                   key_domain=lambda key: bool(key), enumerates=True)
    monkeypatch.setitem(bindings.REGISTRY, ("probe_iface", IOS), c.Binding("probe_iface", IOS, (table,), (), {}))
    category = replace(declaration(), name="probe_iface", cells=bgp.CATEGORY.cells, fields=FIELDS,
                       key_domain=table.key_domain,
                       kinds=(c.ClaimKind("probe_iface.up", ("probe.table",)),),
                       decode=lambda device, values, cell: c.FamilyFacts(tuple(
                           c.FactRecord(c.SubjectKey(device, cell, key), FIELDS,
                                        {"key": key, "present": True, **record})
                           for key, record in values["probe.table"].items())),
                       rows=lambda obligation: (c.Row(obligation.subject, "up", c.Equals(True),
                                                      c.Polarity.ASSERTED, "point", "points",
                                                      "probe.table / up"),))
    monkeypatch.setitem(categories.REGISTRY, "probe_iface", category)
    instance = ReadInstance.create("ios-01", IOS, "probe.table", bgp.CELL, {}, table.command)
    item = Obligation("2" * 16, "ios-01", "probe_iface.up", "Gi1", {}, cell=bgp.CELL,
                      category="probe_iface", reads=(instance.read,))
    part = c.Unreadable("Gi1", frozenset({"up"}), "unknown_word", "up-ish", "P-probe")
    stub = c.Unreadable("Gi9", None, "uncertified_name", "Gi9", "P-probe")
    index = FactIndex([instance], [observed(instance, c.ParseResult(
        {"Gi1": {"up": True}, "Gi2": {"up": True}}, (part, stub)))], [item])
    entry, = index.history(item)
    assert entry.error is None
    facts = {fact.subject.key: fact for fact in entry.family.records}
    assert facts["Gi1"].unreadable == frozenset({"up"}) and not facts["Gi2"].unreadable
    assert facts["Gi9"].unreadable == frozenset({"*"})
    failures = verdict._row_failures(item, entry, index)
    assert "unreadable (unknown_word)" in failures["EVIDENCE_UNAVAILABLE"]
    assert "INTEGRITY_FAILED" not in failures


def test_a_sealed_read_the_kind_does_not_name_resolves_to_no_declaration(joined, monkeypatch):
    item, install = joined
    install(lambda device, values, cell: c.FamilyFacts(()))
    stray = ReadInstance.create("ios-01", IOS, "probe.own", bgp.CELL, {}, "show probe own")
    item = replace(item, kind="probe.joined", reads=(stray.read,))
    index = FactIndex([stray], [], [item])
    assert index.read_for(item, stray.read).read_id == "probe.own"
    category = categories.get("probe")
    monkeypatch.setitem(categories.REGISTRY, "probe", replace(category, kinds=(
        *category.kinds, c.ClaimKind("probe.other", ("bgp.summary",)))))
    with pytest.raises(ValueError, match="No declared read"):
        index.read_for(replace(item, kind="probe.other"), stray.read)


def test_lands_in_names_the_read_that_will_supply_a_missing_field(monkeypatch):
    fields = (*FIELDS[:2], c.FactField("mode", c.Role.CONFIG, values={"active", "passive"}, optional=True,
                                       lands_in="mode has no read source on ios yet; "
                                                "the channel-group configuration read supplies it"))
    item = Obligation("3" * 16, "ios-01", "probe.mode", "Gi1", {}, cell=bgp.CELL, category="probe")
    row = c.Row(item.subject, "mode", c.Equals("active"), c.Polarity.ASSERTED, "point", "point",
                "probe.table / mode")
    monkeypatch.setitem(categories.REGISTRY, "probe", replace(
        declaration(), fields=fields, rows=lambda obligation: (row,)))
    family = c.FamilyFacts((c.FactRecord(item.subject, fields, {"key": "Gi1", "present": True}),))
    failures = verdict._row_failures(item, CellFacts(family), SimpleNamespace())
    assert failures == {"EVIDENCE_UNAVAILABLE": (
        "Gi1 / mode: field_missing; evidence needed from probe.table / mode to evaluate equals; "
        "mode has no read source on ios yet; the channel-group configuration read supplies it")}
    plain = replace(fields[2], lands_in=None)
    monkeypatch.setitem(categories.REGISTRY, "probe", replace(
        declaration(), fields=(*fields[:2], plain), rows=lambda obligation: (row,)))
    family = c.FamilyFacts((c.FactRecord(item.subject, (*fields[:2], plain), {"key": "Gi1", "present": True}),))
    assert verdict._row_failures(item, CellFacts(family), SimpleNamespace()) == {"EVIDENCE_UNAVAILABLE": (
        "Gi1 / mode: field_missing; evidence needed from probe.table / mode to evaluate equals")}


def test_part_detail_is_printed_only_when_present():
    instance = ReadInstance.create("ios-01", IOS, "bgp.summary", bgp.CELL, {},
                                   bindings.read_for(IOS, "bgp.summary", bgp.CELL).command)
    plain = c.Unreadable("10.100.0.2", None, "unknown_word", "Opaque", "P-probe")
    explained = replace(plain, key="10.100.0.3", detail="port name bootpc is not in the certified table")
    index = FactIndex([instance], [observed(instance, c.ParseResult(value(), (plain, explained)))], [])
    assert index.unreadable_summary() == (
        "bgp.summary on ios-01: 10.100.0.2 unreadable (unknown_word; closes P-probe); "
        "bgp.summary on ios-01: 10.100.0.3 unreadable (unknown_word; "
        "port name bootpc is not in the certified table; closes P-probe)")
    assert index.unreadable_detail(c.SubjectKey("ios-01", bgp.CELL, "10.100.0.2")) == (
        "unknown_word; closes P-probe; "
        "unknown_word; port name bootpc is not in the certified table; closes P-probe")


def kind_line(rendered, platform, kind):
    return next(line for line in rendered.splitlines() if line.startswith(f"bgp | {platform} | {kind} |"))


def test_the_ios_admin_down_kind_is_sampled_points():
    from ansible_collections.converg.verify.plugins.plugin_utils import catalogue

    rendered = catalogue.render("bgp")
    assert kind_line(rendered, IOS, bgp.SESSION_ADMIN_DOWN).split(" | ")[4] == "points"
    assert kind_line(rendered, IOS, bgp.SESSION_ESTABLISHED).split(" | ")[4] == "interval"


def test_anchored_platform_read_has_an_interval_ceiling():
    from ansible_collections.converg.verify.plugins.plugin_utils import catalogue

    rendered = catalogue.render("bgp")
    assert kind_line(rendered, "arista.eos.eos", bgp.SESSION_ESTABLISHED).split(" | ")[4] == "interval"


def test_an_admission_is_not_printed_above_its_platforms_temporal_kinds():
    from ansible_collections.converg.verify.plugins.plugin_utils import catalogue

    binding = bindings.get("bgp", IOS)
    enabled = next(a for a in binding.admissions if a.attribute == "enabled")
    assert engine.validate_admission(bgp.CATEGORY, binding, enabled) == "interval"
    assert catalogue.admission_ceiling(bgp.CATEGORY, binding, enabled) == (
        "points to interval by claim kind (see the claim kind lines)")
    remote = next(a for a in binding.admissions if a.attribute == "remote_as")
    assert catalogue.admission_ceiling(bgp.CATEGORY, binding, remote) == "point"


def test_derived_rows_must_agree_with_the_declared_kind_witness(monkeypatch):
    from ansible_collections.converg.verify.plugins.plugin_utils import adapters

    for kinds in (tuple(replace(k, witness=None) for k in bgp.KINDS),
                  tuple(replace(k, witness="age") if k.name == bgp.SESSION_ADMIN_DOWN else k
                        for k in bgp.KINDS)):
        monkeypatch.setitem(categories.REGISTRY, "bgp", replace(bgp.CATEGORY, kinds=kinds))
        task = bgp_task(1, "ios-01", "10.100.0.2", "65002", "65001")
        if kinds[5].witness:
            task["fields"] = adapters.for_action(task["action"]).extract({
                "config": {"as_number": "65001", "neighbors": [
                    {"neighbor_address": "10.100.0.2", "remote_as": "65002", "shutdown": {"set": True}}]},
                "state": "merged"})
        intents = planning.build_plan([task], HOSTVARS).intents
        assert intents
        with pytest.raises(obligations.ClaimKindError, match="declares witness"):
            obligations.derive(intents)
    with pytest.raises(ValueError, match="point claim"):
        c.ClaimKind("probe.x", ("probe.read",), witness="age")


def test_the_catalogue_names_each_actions_states_and_refusal_reasons():
    from ansible_collections.converg.verify.plugins.plugin_utils import adapters, catalogue

    rendered = catalogue.render("bgp")
    lines = rendered.splitlines()
    states = lines[lines.index("category | platform | action | supported states | refused states") + 1:]
    for platform, action in ((IOS, "cisco.ios.ios_bgp_global"), ("arista.eos.eos", "arista.eos.eos_bgp_global")):
        line = next(line for line in states if f"| {action} |" in line)
        assert line.startswith(f"bgp | {platform} | {action} | merged, replaced | ")
        assert ("deleted: The module keeps the router bgp process and removes neighbors in a way that "
                "differs by platform and by what the task names; converg does not claim it yet.") in line
        assert "replaced:" not in line
        assert ("overridden: Override removes every unnamed neighbor in every VRF and family; proving "
                "that needs the configuration read in every cell.") in line
    assert adapters.supported_states() == {"merged", "replaced", "present", "patched", "absent"}


def test_attach_needs_the_owned_reads_and_skips_every_other_read():
    family = c.FamilyFacts(())
    part = c.Unreadable("Gi1", None, "uncertified_name", "Gi1", "P-probe")
    with pytest.raises(TypeError):
        FactIndex._attach(family, SimpleNamespace(fields=FIELDS), "ios-01", bgp.CELL,
                          {"probe.table": (part,)})
    skipped = FactIndex._attach(family, SimpleNamespace(fields=FIELDS), "ios-01", bgp.CELL,
                                {"probe.table": (part,)}, frozenset())
    assert skipped.records == ()
    kept = FactIndex._attach(family, SimpleNamespace(fields=FIELDS), "ios-01", bgp.CELL,
                             {"probe.table": (part,)}, frozenset({"probe.table"}))
    assert [fact.unreadable for fact in kept.records] == [frozenset({"*"})]


def test_an_uncertified_named_source_gives_points(monkeypatch):
    from ansible_collections.converg.verify.plugins.plugin_utils import catalogue

    binding = bindings.get("bgp", IOS)
    other = replace(bgp.CATEGORY.kind(bgp.SESSION_ESTABLISHED), witness="uptime")
    carried = replace(binding, witnesses=(*binding.witnesses,
        c.WitnessSource("uptime", c.WitnessKind.EPOCH, "uncertified", resets_on_leaving=True)),
        # The named source joins the age witness on the one read that carries it.
        reads=tuple(replace(read, witnesses=("age", "uptime")) if "age" in read.witnesses else read
                    for read in binding.reads))
    monkeypatch.setitem(bindings.REGISTRY, ("bgp", binding.platform), carried)
    assert catalogue.kind_ceiling(bgp.CATEGORY, other, carried) == "points"
    assert catalogue.kind_ceiling(bgp.CATEGORY, bgp.CATEGORY.kind(bgp.SESSION_ESTABLISHED), carried) == "interval"
