from dataclasses import replace
from pathlib import Path

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import (
    adapters,
    bindings,
    catalogue,
    engine,
    obligations,
    packs,
    verdict,
)
from ansible_collections.converg.verify.plugins.plugin_utils.categories.bgp import (
    CATEGORY,
    CELL,
    CONFIG_READ,
    NEIGHBOR_ACTIVATED,
    NEIGHBOR_CONFIGURED,
    NEIGHBOR_NOT_ACTIVATED,
    SESSION_ADMIN_DOWN,
    SESSION_ESTABLISHED,
)
from ansible_collections.converg.verify.plugins.plugin_utils.contract import (
    Assertion,
    Cell,
    DefaultFill,
    Equals,
    Polarity,
    Role,
    RowStatus,
    SubsetOf,
)
from ansible_collections.converg.verify.plugins.plugin_utils.packs import eos, ios
from read_fixtures import decide_observations, preservation_evaluate
from test_contract import declaration, probe_binding, subject
from test_intent import EOS_ACTION, config_task, ios_neighbor
from test_preservation import obligation, observation
from test_verdict import observations_for, session_obligation

FIXTURES = Path(__file__).parent / "fixtures"


def test_catalogue_admissions_have_refuting_reader_fixtures():
    for binding, admission in ((b, a) for b in bindings.for_category(CATEGORY.name) for a in b.admissions):
        pack = packs.for_platform(binding.platform)
        if admission.attribute == "activated":
            # The activation admission refutes on the activation read: a configured peer with
            # no family key decodes as not activated.
            activation = bindings.normalize(pack.platform, "bgp.activation",
                                            Path(admission.negative_fixture).read_text(), CELL)
            summary = bindings.normalize(pack.platform, "bgp.summary",
                                         (FIXTURES / "bgp_vrf" / "eos_summary_default_estab.json").read_text(), CELL)
            family = CATEGORY.decode("router", {"bgp.summary": summary, "bgp.activation": activation.value}, CELL)
            assert [f.subject.key for f in family.records if f.values["activated"] is False] == ["10.255.93.4"]
            assert engine.validate_admission(CATEGORY, binding, admission) == "point"
            assert admission.human_read.startswith("show bgp summary")
            continue
        if admission.attribute == "vrfs":
            # An extra configured VRF refutes an allowed set containing only default.
            value = bindings.normalize(pack.platform, CONFIG_READ, Path(admission.negative_fixture).read_text(), CELL)
            family = CATEGORY.decode("router", {CONFIG_READ: value}, CELL)
            assert admission.field == "configured_vrfs"
            actual = family.context.values[admission.field]
            assert actual == ("CVAF", "default")
            assert engine.evaluate_expectation(SubsetOf(("default",)), actual).status is RowStatus.REFUTED
            assert engine.validate_admission(CATEGORY, binding, admission) == "point"
            assert admission.human_read.startswith(bindings.read_for(pack.platform, CONFIG_READ, CELL).command)
            continue
        if admission.attribute == "remote_as_from_peer_group":
            # The member marker derives no claim. Its field is the configuration read's membership
            # field, and the fixture prints no neighbor configured through a peer group.
            value = bindings.normalize(pack.platform, CONFIG_READ, Path(admission.negative_fixture).read_text(), CELL)
            family = CATEGORY.decode("router", {CONFIG_READ: value}, CELL)
            assert admission.field == "configured_through" and family.records
            assert all(f.values.get("configured_through") != "peer_group" for f in family.records)
            assert engine.validate_admission(CATEGORY, binding, admission) == "point"
            assert admission.human_read.startswith(bindings.read_for(pack.platform, CONFIG_READ, CELL).command)
            assert all(admission.attribute not in kind.name for kind in CATEGORY.kinds)
            continue
        if admission.attribute == "shutdown_graceful":
            # The graceful marker derives no claim. The fixture prints no graceful shutdown line.
            assert binding.platform == ios.PLATFORM.platform
            assert "shutdown graceful" not in Path(admission.negative_fixture).read_text()
            assert engine.validate_admission(CATEGORY, binding, admission) == "point"
            assert admission.human_read.startswith(bindings.read_for(pack.platform, CONFIG_READ, CELL).command)
            assert all(admission.attribute not in kind.name for kind in CATEGORY.kinds)
            continue
        if admission.attribute == "shutdown_cleared":
            # A false IOS shutdown setting is claimed with no shutdown line left. The fixture keeps a
            # graceful line, which refutes that claim.
            assert binding.platform == ios.PLATFORM.platform and admission.field == "shutdown_line"
            value = bindings.normalize(pack.platform, CONFIG_READ, Path(admission.negative_fixture).read_text(), CELL)
            family = CATEGORY.decode("router", {CONFIG_READ: value}, CELL)
            actual = [f.values[admission.field] for f in family.records]
            assert actual == ["graceful"]
            assert engine.evaluate_expectation(Equals("none"), actual[0]).status is RowStatus.REFUTED
            assert engine.validate_admission(CATEGORY, binding, admission) == "point"
            assert admission.human_read.startswith(bindings.read_for(pack.platform, CONFIG_READ, CELL).command)
            continue
        value = bindings.normalize(pack.platform, "bgp.summary", Path(admission.negative_fixture).read_text())
        family = CATEGORY.decode("router", {"bgp.summary": value}, CELL)
        ceiling = engine.validate_admission(CATEGORY, bindings.get(CATEGORY.name, binding.platform), admission)
        assert ceiling == ("interval" if admission.attribute == "enabled" else "point")
        if admission.field == "present":
            assert not family.records
        elif admission.field == "state":
            assert all(f.values["state"] != "Established" for f in family.records)
        else:
            # A real reader value refutes a different configured AS expectation.
            fact = family.context if admission.field == "local_as" else family.records[0]
            assert fact.values[admission.field] != 65099
        assert admission.human_read.startswith(bindings.read_for(pack.platform, "bgp.summary", CELL).command)
    rendered = catalogue.render(CATEGORY.name)
    # The enabled admission is never printed above what one of its session kinds can reach.
    assert ("cisco.ios.ios | enabled | points to interval by claim kind (see the claim kind lines) | "
            in rendered)
    assert "arista.eos.eos | enabled | points to interval by claim kind (see the claim kind lines) | " in rendered
    assert "| enabled | interval |" not in rendered
    for platform in (ios.PLATFORM.platform, eos.PLATFORM.platform):
        assert f"bgp | {platform} | bgp.process.present | bgp.summary | point | none" in rendered
        assert (f"bgp | {platform} | bgp.session.admin_down | bgp.summary | points | "
                "administrative shutdown evidence is missing") in rendered
    # IOS adds the neighbor detail read to the session claim: only that read shows a graceful timer.
    assert ("bgp | cisco.ios.ios | bgp.session.established | bgp.summary, bgp.neighbor_detail | interval | none"
            in rendered)
    assert ("bgp | cisco.ios.ios | bgp.neighbor.no_shutdown_line | bgp.config, bgp.neighbor_detail | point | "
            "the router bgp configuration") in rendered
    assert "bgp | arista.eos.eos | bgp.session.established | bgp.summary | interval | none" in rendered

def test_compiled_assertions_and_rows_are_cell_qualified_and_roles_are_typed():
    from ansible_collections.converg.verify.plugins.plugin_utils.intent import compile_intent

    item = compile_intent([config_task(1, "ios-01", [ios_neighbor()])])[0]
    assert item.subject.cell == CELL
    assert not any(a.attribute == "activated" for a in item.assertions)
    rows = [row for group in obligations.derive([item]) for row in group.rows]
    assert rows and all(row.subject.cell == CELL and row.human_read for row in rows)
    assert next(f for f in CATEGORY.fields if f.name == "remote_as").role == Role.CONFIG
    assert next(f for f in CATEGORY.fields if f.name == "age").role == Role.WITNESS
    for polarity in (Polarity.ABSENT, Polarity.DEFAULT):
        forged = replace(item, assertions=(Assertion("remote_as", 65002, polarity),))
        with pytest.raises(obligations.ObligationDerivationError):
            obligations.derive([forged])
    with pytest.raises(obligations.ObligationDerivationError):
        obligations.derive([replace(item, subject=replace(item.subject,
            cell=Cell((("vrf", "other"), ("afi", "ipv4"), ("safi", "unicast")))))])


def test_rows_cannot_be_weakened_or_relabelled():
    item = session_obligation()
    weakened = replace(item, rows=(replace(item.rows[-1], expected="Idle"),))
    result = decide_observations([weakened], observations_for([weakened]), [])
    assert result.codes[0] == "INTEGRITY_FAILED"
    assert "admitted derivation" in result.findings[0].detail


def test_point_only_platform_cannot_borrow_an_ios_witness(monkeypatch):
    from ansible_collections.converg.verify.plugins.plugin_utils.bindings import eos_bgp
    # Synthetic point-only binding retains the cross-platform witness refusal.
    monkeypatch.setitem(bindings.REGISTRY, ('bgp', eos.PLATFORM.platform), replace(
        eos_bgp.BINDING, reads=tuple(replace(r, witnesses=()) for r in eos_bgp.READS)))
    from ansible_collections.converg.verify.plugins.plugin_utils.records import Observation
    from read_fixtures import bgp_read, record
    from test_age_witness import value
    read = bgp_read(platform=eos.PLATFORM.platform)
    obs = Observation(**{**observation().to_dict(), "pack": "converg.verify.eos", "read": read.read})
    result = preservation_evaluate({"enabled": True, "excluded": {}, "started_monotonic": 10},
                                   ["ios-01"], [obs], [replace(obligation(), reads=(read.read,))])
    assert result["findings"][0]["status"] == "HEALTHY_AT_READ"
    assert result["findings"][0]["exclusion_reason"] is None
    assert "the EOS clock basis is uncertified" in result["findings"][0]["detail"]
    assert bool(bindings.read_for(eos.PLATFORM.platform, "bgp.summary", CELL).witnesses) is False
    # The claim as EOS derives it: EOS has no neighbor detail read, so its claim holds no detail guard.
    ios_claim = session_obligation()
    item = replace(ios_claim, expected={k: v for k, v in ios_claim.expected.items() if k != "graceful_timer"})
    item = replace(item, rows=CATEGORY.rows(item), reads=(bgp_read(platform=eos.PLATFORM.platform).read,))
    observed = record(value(), platform=eos.PLATFORM.platform, count=1)
    result = decide_observations([item], [observed], [])
    assert result.codes == ["CONVERGENCE_TIMEOUT"]
    assert result.findings[0].evidence_basis != "age_witness"


def test_unclaimed_leaf_keeps_claims_and_invalid_boolean_is_refused():
    adapter = adapters.for_action("cisco.ios.ios_bgp_global")
    fields = adapter.extract({"config": {"as_number": "65001", "neighbors": [
        {"neighbor_address": "10.100.0.2", "remote_as": "65002", "shutdown": {"set": "false"}}]},
        "state": "merged"})
    assert not adapter.supports(fields)
    fields["neighbors"][0]["shutdown"]["set"] = False
    fields["shape"] += ("config.neighbors[].unadmitted",)
    assert adapter.supports(fields)


@pytest.mark.parametrize("count", [0, 1, 2])
def test_surfaced_device_counts_have_one_plural_rule(count):
    from ansible_collections.converg.verify.plugins.plugin_utils.evidence_text import counted

    scope = {"intent": {"devices": [str(n) for n in range(count)], "obligations": [],
                        "proven": [], "domain": "test", "domains": [], "evidence_scopes": []},
             "preservation": "test", "unclaimed": []}
    assert f"on {counted(count, 'device')} " in verdict.scope_text(scope)
    assert counted(count, "device") == f"{count} {'device' if count == 1 else 'devices'}"


def _compiled_intent(host="ios-01", action=None, as_number="65001", neighbors=None):
    """One compiled intent from one real vendor-validated task."""
    from ansible_collections.converg.verify.plugins.plugin_utils.intent import compile_intent

    task = config_task(1, host, neighbors or [ios_neighbor()],
                       **({"action": action, "as_number": as_number} if action else {}))
    return compile_intent([task])[0]


@pytest.mark.parametrize("state", ["merged", "replaced"])
def test_silent_address_family_has_no_activation_claim(state):
    """Summary preconditions cannot supply an expression missing from the task."""
    for host, action, as_number, neighbors in (
        ("ios-01", None, "65001", [ios_neighbor()]),
        ("eos-01", EOS_ACTION, "65002",
         [{"neighbor_address": "10.100.0.1", "remote_as": "65001"}]),
    ):
        item = _compiled_intent(host, action, as_number, neighbors)
        item = engine.fill_defaults(CATEGORY, bindings.get(CATEGORY.name, item.platform),
                                    replace(item, state=state))
        assert not any(a.attribute == "activated" for a in item.assertions)
        kinds = [group.kind for group in obligations.derive([item])]
        assert NEIGHBOR_ACTIVATED not in kinds and NEIGHBOR_NOT_ACTIVATED not in kinds
        explicit = replace(item, assertions=(*item.assertions, Assertion("activated", True)))
        if host.startswith("ios"):
            # IOS has no activation read yet, so the attribute has no admission there.
            with pytest.raises(obligations.ObligationDerivationError,
                               match="unadmitted attribute activated on cisco.ios.ios"):
                obligations.derive([explicit])
            continue
        assert NEIGHBOR_ACTIVATED in [group.kind for group in obligations.derive([explicit])]
        # Configured but not activated: the neighbor is claimed configured and not activated,
        # and no session claim is derived for this family.
        false = replace(item, assertions=(*item.assertions, Assertion("activated", False)))
        derived = obligations.derive([false])
        kinds = [group.kind for group in derived]
        assert NEIGHBOR_NOT_ACTIVATED in kinds and NEIGHBOR_ACTIVATED not in kinds
        assert not {SESSION_ESTABLISHED, SESSION_ADMIN_DOWN, NEIGHBOR_CONFIGURED} & set(kinds)
        quiet = next(group for group in derived if group.kind == NEIGHBOR_NOT_ACTIVATED)
        assert [row.field for row in quiet.rows] == ["remote_as", "activated"]


def test_absence_polarity_is_refused_even_when_every_other_assertion_is_complete():
    """The polarity guard must fire on its own, not because something else is missing."""
    item = _compiled_intent()
    assert obligations.derive([item]), "the unforged intent must derive cleanly"
    forged = replace(item, assertions=tuple(
        replace(a, polarity=Polarity.ABSENT) if a.attribute == "remote_as" else a
        for a in item.assertions))
    assert forged.remote_as == item.remote_as, "value must survive so only polarity differs"
    with pytest.raises(obligations.ObligationDerivationError,
                       match="absence is a presence or sequence claim"):
        obligations.derive([forged])


def test_a_default_assertion_needs_a_declared_fill_for_its_own_platform():
    """A DEFAULT polarity claims a platform licensed the value. Check that it did.

    Two axes: a value nobody declared, and a value declared for a different platform.
    Without both checks a forged document could licence any silence it liked.
    """
    item = _compiled_intent("eos-01", EOS_ACTION, "65002",
                            [{"neighbor_address": "10.100.0.1", "remote_as": "65001"}])
    forged = replace(item, assertions=(*item.assertions,
                                      Assertion("activated", True, Polarity.DEFAULT)))
    with pytest.raises(obligations.ObligationDerivationError, match="unlicensed default assertion"):
        obligations.derive([forged])

    category = declaration()
    declared = replace(category.attributes[0],
                       defaults=(DefaultFill("platform", True, "S-probe-default"),))
    licensed = replace(category, attributes=(declared, *category.attributes[1:]))
    empty = engine.assert_named(licensed, probe_binding(), subject(), {})
    claimed = replace(empty, assertions=(Assertion("enabled", True, Polarity.DEFAULT),))
    engine.validate_assertions(licensed, probe_binding(), claimed)

    elsewhere = replace(licensed, attributes=(
        replace(declared, defaults=(DefaultFill("other", True, "S-probe-default"),)),
        *category.attributes[1:]))
    with pytest.raises(ValueError, match="unlicensed default assertion"):
        engine.validate_assertions(elsewhere, probe_binding(), claimed)


@pytest.mark.parametrize("check", ["validate_kind_requirements", "validate_platform_consistency"])
def test_reconciliation_reports_the_platform_validator_error(monkeypatch, check):
    from ansible_collections.converg.verify.plugins.plugin_utils import bindings, deciding
    from support.ledger import legacy_writer
    from test_deciding import fragment, neighbor_plan, seal

    plan = seal(neighbor_plan(writer=lambda record: legacy_writer(monkeypatch, record)))
    fragments = [fragment(digest=plan["digest"])]
    assert deciding.reconcile(plan, fragments).status == "PASS"

    def reject(*_args):
        raise ValueError("fixture platform contract rejected the input")

    monkeypatch.setattr(bindings, check, reject)
    decision = deciding.reconcile(plan, fragments)
    assert decision.status == "FAIL"
    prefix = ("platform proof contract is invalid" if check == "validate_kind_requirements"
              else "no valid sealed policy or reads")
    assert ("INTEGRITY_FAILED", f"{prefix}: fixture platform contract rejected the input") in decision.problems
