"""A passing scope cannot be selected by outcome."""
import json
from copy import deepcopy
from dataclasses import replace

import pytest
from ansible.errors import AnsibleError
from ansible_collections.converg.verify.plugins.plugin_utils import (
    artifact,
    bindings,
    deciding,
    preservation,
    verdict,
)
from ansible_collections.converg.verify.plugins.plugin_utils.packs import ios
from read_fixtures import decide_observations, record
from support.ledger import anchor_run
from test_deciding import action, enforce_action, stored_run
from test_preservation import integrated, observation, report

pytestmark = pytest.mark.usefixtures("synthetic_negative_witness")


def unknown_report():
    obs = observation("Idle").to_dict()
    obs["rounds"][-1]["value"]["neighbors"]["10.100.0.3"]["age"]["certified"] = False
    from ansible_collections.converg.verify.plugins.plugin_utils.records import Observation
    return report(Observation(**obs))


@pytest.mark.parametrize("reason", ["failed", "refuted", "unhealthy", "operator_waiver", None, ""])
def test_exclusion_reason_is_closed(reason):
    result = unknown_report()
    result["findings"][0]["exclusion_reason"] = reason
    with pytest.raises(ValueError, match="exclusion reason must describe evidence availability"):
        preservation.validate_result(result, "PASS", [])


def test_refuted_finding_cannot_be_excluded():
    result = report(observation("Idle", 5))
    result["findings"][0].update(in_scope=False, exclusion_reason="no_certified_age_witness")
    with pytest.raises(ValueError, match="refuted findings cannot be excluded"):
        preservation.validate_result(result, "FAIL", ["PRESERVATION_REFUTED"])


@pytest.mark.parametrize("reason", sorted(preservation.REASON_TEXT))
def test_refuted_witness_cannot_be_relabeled_unknown(reason):
    result = report(observation("Idle", 5))
    result["findings"][0].update(status="UNKNOWN", evidence_scope="none", in_scope=False, exclusion_reason=reason)
    result["counts"].update(refuted=0, unknown=1)
    with pytest.raises(ValueError, match="contradicts its retained witness"):
        preservation.validate_result(result, "PASS", [])


@pytest.mark.parametrize("seconds,status", [(5, "REESTABLISHED"), (16, "REESTABLISHED"),
                                          (17, "HEALTHY_AT_READ"), (24, "HEALTHY_AT_READ"), (25, "HEALTHY_AT_READ"), (26, "PRESERVED")])
def test_reestablishment_requires_strict_upper_bound(seconds, status):
    result = report(observation(seconds=seconds))
    item = result["findings"][0]
    assert item["status"] == status
    assert result["counts"][status.lower()] == 1
    assert item["in_scope"] is (status != "UNKNOWN")
    if status == "REESTABLISHED":
        assert item["claim"] == "established_during_window"
        assert item["healthy_at_start"] == "UNKNOWN"
        assert "not Established at some point inside it" in item["detail"]
        assert "Whether it was healthy before the change" in item["detail"]


def test_reestablished_fleet_is_visible_and_not_excluded():
    decision, _, _ = integrated(seconds=5)
    assert decision.status == "PASS"
    assert decision.preservation["counts"] == {"healthy_at_read": 0,
        "preserved": 0, "reestablished": 1, "unknown": 0, "refuted": 0}
    assert decision.preservation["findings"][0]["exclusion_reason"] is None
    assert "1 re-established during the change window" in decision.summary
    assert "not Established at some point inside it" in decision.summary
    assert "does not distinguish a flap from recovery" in decision.summary
    assert "preservation evaluated for sessions" in decision.summary
    assert "preservation proven for" not in decision.summary


@pytest.mark.parametrize("enabled", [True, False])
def test_scope_is_in_public_artifact_and_summary(tmp_path, enabled):
    import json
    decision, plan, frag = integrated(enabled=enabled)
    body, _ = deciding.build_body_and_counts(plan, [frag])
    written = artifact.write(tmp_path, "scoped", decision, body, {})
    public = artifact.public_result("scoped", decision, written,
                                    {"tasks": 1, "obligations": 1, "observations": 1})
    evidence = json.loads(written.path.read_text())
    assert public["scope"] == evidence["result"]["scope"] == decision.scope
    assert verdict.scope_text(public["scope"]) in public["summary"]
    assert public["scope"]["intent"]["obligations"] == [item["obligation_id"] for item in plan["obligations"]]
    assert "ipv4 unicast (default vrf)" in public["summary"]
    for hole in ("deletions", "other cells", "other devices"):
        assert hole in public["summary"]


def test_early_failure_still_has_scope():
    decision = decide_observations([], [], [("INTEGRITY_FAILED", "no trusted plan")])
    assert decision.status == "FAIL"
    assert "0/0 proven, no domain" in decision.summary
    assert "preservation not evaluated" in decision.summary
    verdict.validate_scope(decision.scope, decision.summary, None, "FAIL")


@pytest.mark.parametrize("part", ["scope", "summary", "warning", "policy"])
def test_enforce_rejects_scope_or_warning_removal(tmp_path, monkeypatch, part):
    decision, _, _ = integrated(seconds=5)
    record = {"status": decision.status, "summary": decision.summary, "scope": decision.scope,
              "failure_codes": decision.codes, "preservation": decision.preservation}
    if part == "warning":
        record["summary"] = record["summary"].replace("1 re-established", "0 re-established")
    else:
        record.pop({"policy": "preservation"}.get(part, part))
    stored_run(tmp_path, record)
    message = {
        "scope": "missing or invalid verdict scope",
        "summary": "summary must display the verdict scope",
        "warning": "summary must display the verdict scope",
        "policy": "scope differs from preservation evidence",
    }[part]
    with pytest.raises(AnsibleError, match=message):
        action(enforce_action, monkeypatch).run()


@pytest.mark.parametrize("part", ["reason", "refuted", "relabel", "counts", "holes"])
def test_enforce_independently_rejects_tampered_policy(tmp_path, monkeypatch, part):
    decision, _, _ = integrated("Idle", 5)
    if part == "reason":
        decision, _, _ = integrated("Idle", seconds=24)
        decision.preservation["findings"][0]["exclusion_reason"] = "failed"
    elif part == "refuted":
        decision.preservation["findings"][0].update(
            in_scope=False, exclusion_reason="no_certified_age_witness")
    elif part == "relabel":
        decision.preservation["findings"][0].update(
            status="UNKNOWN", evidence_scope="none", in_scope=False, exclusion_reason="no_certified_age_witness")
        decision.preservation["counts"].update(refuted=0, unknown=1)
    elif part == "counts":
        decision.preservation["counts"]["refuted"] = 0
    else:
        decision.preservation["open"] = []
    stored_run(tmp_path, {"status": "FAIL", "summary": decision.summary,
                         "scope": decision.scope, "failure_codes": decision.codes,
                         "preservation": decision.preservation})
    # Audit mode must also reject corrupt policy evidence.
    message = {
        "reason": "exclusion reason must describe evidence availability",
        "refuted": "refuted findings cannot be excluded",
        "relabel": "finding contradicts its retained witness",
        "counts": "preservation counts do not match findings",
        "holes": "preservation domain holes are missing",
    }[part]
    with pytest.raises(AnsibleError, match=message):
        action(enforce_action, monkeypatch, args={"mode": "audit"}).run()


def test_artifact_rejects_scope_removal(tmp_path):
    decision, plan, frag = integrated()
    object.__setattr__(decision, "scope", None)
    with pytest.raises(artifact.ArtifactError, match="scope"):
        artifact.write(tmp_path, "test", decision,
                       deciding.build_body_and_counts(plan, [frag])[0], {})


def test_failed_intent_is_never_removed_from_scope():
    decision, _, _ = integrated()
    failed = [replace(finding, status="failed", code="STATE_MISMATCH", detail="bad") for finding in decision.findings]
    decision = replace(decision, status="FAIL", codes=["STATE_MISMATCH"], findings=failed,
                       domains=[{**decision.domains[0], "proven": 0}])
    assert decision.scope["intent"]["obligations"] == [finding.obligation_id for finding in failed]
    assert decision.scope["intent"]["proven"] == []
    with pytest.raises(ValueError, match="every intent obligation"):
        verdict.validate_scope(decision.scope, decision.summary, decision.preservation, "PASS")


def test_enforce_requires_explicit_policy_even_with_matching_scope(tmp_path, monkeypatch):
    decision, _, _ = integrated()
    decision = replace(decision, preservation=None)
    stored_run(tmp_path, {"status": decision.status, "summary": decision.summary,
                         "scope": decision.scope, "failure_codes": []})
    with pytest.raises(AnsibleError, match="explicit preservation policy evidence"):
        action(enforce_action, monkeypatch).run()


@pytest.mark.parametrize("part,message", [
    ("membership", "explicit scope membership"),
    ("in_scope_reason", "in-scope findings cannot carry exclusions"),
    ("unknown_in_scope", "unknown findings cannot claim proof"),
    ("observed_excluded", "observed outcomes cannot be excluded"),
    ("no_witness", "finding contradicts its retained witness"),
    ("no_source", "no certified window witness"),
    ("bounds", "alters its witness bounds"),
])
def test_scope_and_witness_guards(part, message):
    result = unknown_report() if part == "unknown_in_scope" else report()
    item = result["findings"][0]
    if part == "membership":
        item["in_scope"] = 1
    elif part == "in_scope_reason":
        item["exclusion_reason"] = "no_certified_age_witness"
    elif part == "unknown_in_scope":
        item.update(in_scope=True, exclusion_reason=None)
    elif part == "observed_excluded":
        item.update(in_scope=False, exclusion_reason="no_certified_age_witness")
    elif part == "no_witness":
        item["evidence"]["age"]["certified"] = False
    elif part == "no_source":
        item["evidence"]["age"]["basis"] = "undeclared_source"
    else:
        item["evidence"]["age_bounds_seconds"] = [999, 1000]
    with pytest.raises(ValueError, match=message):
        preservation.validate_result(result, "PASS", [])


@pytest.mark.parametrize("part", ["intent", "preservation"])
def test_scope_cannot_change_domain(part):
    decision, _, _ = integrated()
    scope = deepcopy(decision.scope)
    if part == "intent":
        scope["intent"]["domain"] = "all routing state"
    else:
        scope["preservation"] = "all sessions preserved"
    summary = "all good; scope: " + verdict.scope_text(scope)
    message = {"intent": "intent domain differs from its covered domains",
               "preservation": "scope differs from preservation evidence"}[part]
    with pytest.raises(ValueError, match=message):
        verdict.validate_scope(scope, summary, decision.preservation, "PASS")


def test_long_failure_keeps_full_scope_and_reestablished_warning():
    decision, _, _ = integrated(seconds=5)
    decision = replace(decision, status="FAIL", codes=["INTEGRITY_FAILED"],
                       summary="INTEGRITY_FAILED: " + "long diagnostic " * 100)
    assert len(decision.summary) <= 1024
    assert "1 re-established during the change window" in decision.summary
    # The diagnostic cannot be shown whole, so it is cut at a word and the scope stays whole.
    assert decision.summary.endswith(" ... (the full text is in the evidence file); scope: "
                                     + verdict.scope_text(decision.scope))
    verdict.validate_scope(decision.scope, decision.summary, decision.preservation, "FAIL")


def test_vacuous_preservation_does_not_claim_health():
    decision, _, _ = integrated("Idle", 100)
    assert decision.status == "PASS"
    assert "1 vacuous: not Established throughout the window" in decision.summary
    assert decision.preservation["findings"][0]["healthy_at_start"] == "REFUTED"


def test_single_bgp_scope_text_is_unchanged():
    from test_verdict import established_obligations, observations_for

    items = established_obligations()
    decision = decide_observations(items, observations_for(items), [])
    assert decision.scope['intent']['domains'] == [
        {'category': 'bgp', 'cell': {'afi': 'ipv4', 'safi': 'unicast', 'vrf': 'default'},
         'obligations': 3, 'proven': 3}]
    assert verdict.scope_text(decision.scope) == (
        '3/3 obligations proven for transcript intent in ipv4 unicast (default vrf) '
        'on 1 device (evidence: read, sampled reads); preservation not evaluated; '
        'not covered: deletions, other cells, other devices; '
        '0 unclaimed tasks, 0 unclaimed leaves on 0 devices')
    verdict.validate_scope(decision.scope, decision.summary, None, 'PASS')


@pytest.fixture
def hsrp_category(monkeypatch):
    from ansible_collections.converg.verify.plugins.plugin_utils import categories
    from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
    from ansible_collections.converg.verify.plugins.plugin_utils.records import Obligation

    cells = (c.Cell.from_dict({'vlan': '10'}), c.Cell.from_dict({'vlan': '20'}))
    boolean = lambda value: type(value) is bool
    fields = (c.FactField('active', c.Role.CONFIG, boolean),)

    def rows(item):
        return (c.Row(item.subject, 'active', c.Equals(item.expected['active']), c.Polarity.ASSERTED,
                      'point', 'point', 'show hsrp / active'),)

    def omega(intents):
        # A safe obligation identifier from the vlan and the group, as production plans use.
        derived = [Obligation(f'{int(item.cell.to_dict()["vlan"]):08x}{int(item.peer):08x}', item.device,
                              'hsrp.active', item.peer, {'active': item.enabled},
                              cell=item.cell, category=item.category) for item in intents]
        return [replace(item, rows=rows(item)) for item in derived]

    def decode(device, value, cell):
        return c.FamilyFacts(tuple(
            c.FactRecord(c.SubjectKey(device, cell, key), fields, {'active': active})
            for key, active in value['hsrp.groups']['groups'].items()))

    def schema(value):
        from collections.abc import Mapping
        if (not isinstance(value, Mapping) or set(value) != {'groups'}
                or not isinstance(value['groups'], Mapping)
                or any(not isinstance(key, str) or not key.isdigit() or type(active) is not bool
                       for key, active in value['groups'].items())):
            raise ValueError('invalid HSRP groups')

    category = c.Category(
        name='hsrp', cells=('vlan',),
        attributes=(c.Attribute('enabled', c.Kind.SCALAR, boolean, 'boolean'),), fields=fields,
        kinds=(c.ClaimKind('hsrp.active', ('hsrp.groups',)),), omega=omega, rows=rows, decode=decode,
        describe=lambda cell: f'hsrp groups on vlan {cell.to_dict()["vlan"]}',
        key_domain=lambda key: isinstance(key, str) and key.isdigit(),
        preservation=c.PreservationSpec(
            c.Health('active', c.Equals(True)), None,
            lambda cell, count: (
                f"{'groups' if count is None else str(count) + ' groups'} present at read "
                f"outside transcript intent on vlan {cell.to_dict()['vlan']}")))
    monkeypatch.setitem(categories.REGISTRY, category.name, category)
    binding = c.Binding(category.name, ios.PLATFORM.platform,
        tuple(c.Read('hsrp.groups', cell, 'show hsrp', lambda raw: {}, True, schema=schema, enumerates=True) for cell in cells),
        (c.Admission('enabled', 'active', 'test declaration', 'negative fixture',
                     'show hsrp / active'),), {})
    monkeypatch.setitem(bindings.REGISTRY, (binding.category, binding.platform), binding)
    monkeypatch.setitem(bindings._READ_REGISTRY, (binding.platform, 'hsrp.groups', binding.reads[0].cell), binding.reads[0])
    return category


def hsrp_intents(category, vlan='10', count=5):
    from ansible_collections.converg.verify.plugins.plugin_utils import contract as c

    return [c.AssertionSet(category.name, c.SubjectKey(
        'ios-02', c.Cell.from_dict({'vlan': vlan}), str(index)), ios.PLATFORM.platform,
        (c.Assertion('enabled', True),)) for index in range(count)]


def hsrp_inputs(category, vlan='10', count=5):
    from ansible_collections.converg.verify.plugins.plugin_utils import obligations

    items = obligations.derive(hsrp_intents(category, vlan, count))
    value = {'groups': {str(index): True for index in range(count)}}
    from ansible_collections.converg.verify.plugins.plugin_utils.records import ReadInstance
    declared = bindings.read_for(ios.PLATFORM.platform, 'hsrp.groups', items[0].cell)
    read = ReadInstance.create('ios-02', ios.PLATFORM.platform, declared.read_id, declared.cell, {}, declared.command)
    items = [replace(item, reads=(read.read,), rows=category.rows(item)) for item in items]
    observations = [record(value, device='ios-02', read=read, count=1)]
    return items, observations


def test_two_categories_use_their_own_read_and_counted_domain(hsrp_category, tmp_path, monkeypatch):
    from test_verdict import established_obligations, observations_for

    bgp = established_obligations()
    hsrp, observed = hsrp_inputs(hsrp_category)
    decision = decide_observations(hsrp + bgp, observed + observations_for(bgp), [])
    assert decision.status == 'PASS'
    assert decision.scope['intent']['domains'] == [
        {'category': 'bgp', 'cell': {'afi': 'ipv4', 'safi': 'unicast', 'vrf': 'default'},
         'obligations': 3, 'proven': 3},
        {'category': 'hsrp', 'cell': {'vlan': '10'}, 'obligations': 5, 'proven': 5}]
    assert decision.scope['intent']['domain'] == (
        '3/3 obligations proven for transcript intent in ipv4 unicast (default vrf); '
        '5/5 obligations proven for hsrp groups on vlan 10')
    assert 'vlan 10; on 2 devices' in verdict.scope_text(decision.scope)
    verdict.validate_scope(decision.scope, decision.summary, None, 'PASS')
    from ansible_collections.converg.verify.plugins.plugin_utils import deciding, observing, spool
    from test_deciding import decision_inputs, seal, shared_plan

    run = spool.open_run(tmp_path / 'spool')
    from ansible_collections.converg.verify.plugins.plugin_utils.records import ReadInstance

    declared = bindings.read_for('cisco.ios.ios', 'hsrp.groups', hsrp[0].cell)
    hsrp_read = ReadInstance.create('ios-02', 'cisco.ios.ios', declared.read_id,
                                    declared.cell, {}, declared.command)
    shared = shared_plan()
    plan = seal({**shared, 'run_id': run.token,
                 'devices': ['ios-01', 'ios-02'],
                 # The shared plan already seals the IOS detail read exactly once.
                 'reads': [*shared['reads'], hsrp_read.to_dict()],
                 'packs': {'ios-01': 'cisco.ios.ios', 'ios-02': 'cisco.ios.ios'},
                 'intents': [item.to_dict() for item in hsrp_intents(hsrp_category)] + shared['intents'],
                 'obligations': [item.to_dict() for item in hsrp + bgp]})
    assert len(plan['reads']) == len({read['read'] for read in plan['reads']})
    spool.write_document(run, 'plan', plan)
    fragments = []
    for device, records in [('ios-01', observations_for(bgp)), ('ios-02', observed)]:
        frag = {'device': device, 'plan_digest': plan['digest'],
                'observations': [item.to_dict() for item in records]}
        from read_fixtures import timing
        for observed_record in frag['observations']:
            for number, acquisition in enumerate(observed_record['rounds']):
                acquisition['timing'] = timing(5 + 5 * number, 5 + 5 * number)
        fragments.append(frag)
        spool.write_document(run, observing.observation_document_name(device), frag)
    decision = deciding.reconcile(plan, fragments, run_id=run.token)
    assert decision.status == 'PASS'
    body, counts = deciding.build_body_and_counts(plan, fragments)
    written = artifact.write(run.path, run.token, decision, body, {})
    records = decision_inputs[plan['proof']['source']['capture']['tasks_sha256']]
    for task in records:
        spool.append_task(run, task)
    public = artifact.public_result(run.token, decision, written, {"tasks": len(records), **counts})
    assert artifact.recomputed_result(decision, body)['status'] == 'PASS'
    spool.seal_run(run)
    spool.write_document(run, 'verdict', public)
    anchor_run(run, evidence_path=written.path)
    assert action(enforce_action, monkeypatch).run()['converg_status'] == 'PASS'


def test_domain_counts_keep_refuted_obligations_and_sort_cells(hsrp_category):
    from test_verdict import established_obligations, observations_for

    bgp = established_obligations()
    first, observed_first = hsrp_inputs(hsrp_category)
    second, observed_second = hsrp_inputs(hsrp_category, vlan='20', count=1)
    observed_first[0] = replace(observed_first[0], rounds=(replace(observed_first[0].rounds[0],
        value={'groups': {**observed_first[0].rounds[-1].value['groups'], '0': False}}),))
    decision = decide_observations(second + first + bgp,
                              observed_second + observed_first + observations_for(bgp), [])
    assert decision.codes == ['STATE_MISMATCH']
    assert [(d['category'], d['cell'], d['obligations'], d['proven'])
            for d in decision.domains] == [
        ('bgp', {'afi': 'ipv4', 'safi': 'unicast', 'vrf': 'default'}, 3, 3),
        ('hsrp', {'vlan': '10'}, 5, 4), ('hsrp', {'vlan': '20'}, 1, 1)]
    assert decision.scope['unclaimed'] == []
    verdict.validate_scope(decision.scope, decision.summary, None, 'FAIL')


def test_intent_domain_must_match_its_domains():
    decision, _, _ = integrated()
    scope = deepcopy(decision.scope)
    scope['intent']['domain'] = 'all routing state'
    summary = 'all good; scope: ' + verdict.scope_text(scope)
    with pytest.raises(ValueError, match='intent domain differs from its covered domains'):
        verdict.validate_scope(scope, summary, decision.preservation, 'PASS')


@pytest.mark.parametrize('counts', [(5, 4), (4, 3), (4, 4)])
def test_domain_totals_must_match_the_retained_obligations(counts):
    from test_verdict import established_obligations, observations_for

    items = established_obligations()
    decision = decide_observations(items, observations_for(items), [])
    scope = deepcopy(decision.scope)
    scope['intent']['domains'][0].update(obligations=counts[0], proven=counts[1])
    scope['intent']['domain'] = verdict.render_domains(scope['intent']['domains'])
    summary = 'all good; scope: ' + verdict.scope_text(scope)
    with pytest.raises(ValueError, match='domain counts differ'):
        verdict.validate_scope(scope, summary, None, 'PASS')


def test_adding_a_registered_domain_cannot_widen_scope(hsrp_category):
    decision, _, _ = integrated()
    scope = deepcopy(decision.scope)
    scope['intent']['domains'].append(
        {'category': 'hsrp', 'cell': {'vlan': '10'}, 'obligations': 1, 'proven': 1})
    scope['intent']['domain'] = verdict.render_domains(scope['intent']['domains'])
    summary = 'all good; scope: ' + verdict.scope_text(scope)
    with pytest.raises(ValueError, match='domain counts differ'):
        verdict.validate_scope(scope, summary, decision.preservation, 'PASS')


@pytest.mark.parametrize('change', [
    {'category': 'unregistered'}, {'category': None}, {'cell': {}},
    {'cell': {'afi': 'ipv4', 'safi': 'unicast', 'vrf': 'default', 'extra': 'all'}},
    {'cell': {'afi': 'ipv4', 'safi': 'unicast', 'vrf': 1}},
    {'obligations': 0}, {'obligations': -1}, {'obligations': True}, {'obligations': 1.0},
    {'proven': 2}, {'proven': -1}, {'proven': True}, {'proven': 1.0}, {'extra': 1},
])
def test_invalid_domain_entries_are_rejected(change):
    decision, _, _ = integrated()
    scope = deepcopy(decision.scope)
    scope['intent']['domains'][0].update(change)
    with pytest.raises(ValueError):
        verdict.validate_scope(scope, decision.summary, decision.preservation, 'PASS')


@pytest.mark.parametrize('domains', [None, {}, (), [None], [{}]])
def test_invalid_domain_lists_are_rejected(domains):
    decision, _, _ = integrated()
    scope = deepcopy(decision.scope)
    scope['intent']['domains'] = domains
    with pytest.raises((TypeError, ValueError)):
        verdict.validate_scope(scope, decision.summary, decision.preservation, 'PASS')


def test_duplicate_or_unsorted_domains_are_rejected(hsrp_category):
    items, observed = hsrp_inputs(hsrp_category)
    more, more_observed = hsrp_inputs(hsrp_category, vlan='20')
    decision = decide_observations(items + more, observed + more_observed, [])
    for domains in ([decision.domains[0]] * 2, list(reversed(decision.domains))):
        scope = deepcopy(decision.scope)
        scope['intent']['domains'] = domains
        with pytest.raises(ValueError, match='unique and sorted'):
            verdict.validate_scope(scope, decision.summary, None, 'PASS')


def test_empty_intent_keeps_its_honest_failure_and_empty_domain():
    decision = decide_observations([], [], [])
    assert decision.codes == ['NO_VERIFIABLE_INTENT']
    assert decision.domains == decision.scope['intent']['domains'] == []
    assert decision.scope['intent']['domain'] == '0/0 proven, no domain'
    verdict.validate_scope(decision.scope, decision.summary, None, 'FAIL')
    for domain in ('all routing state', 'transcript intent in ipv4 unicast (default vrf)', ''):
        scope = deepcopy(decision.scope)
        scope['intent']['domain'] = domain
        with pytest.raises(ValueError, match='domain differs'):
            verdict.validate_scope(scope, 'failed; scope: ' + verdict.scope_text(scope), None, 'FAIL')


@pytest.mark.parametrize('empty', [True, False])
def test_domains_are_empty_exactly_when_obligations_are(empty):
    decision = decide_observations([], [], []) if empty else integrated()[0]
    scope = deepcopy(decision.scope)
    scope['intent']['domains'] = ([{'category': 'bgp',
        'cell': {'afi': 'ipv4', 'safi': 'unicast', 'vrf': 'default'},
        'obligations': 1, 'proven': 0}] if empty else [])
    scope['intent']['domain'] = verdict.render_domains(scope['intent']['domains'])
    with pytest.raises(ValueError):
        verdict.validate_scope(scope, 'failed; scope: ' + verdict.scope_text(scope),
                               decision.preservation, 'FAIL')


def test_findings_without_a_domain_are_an_integrity_failure():
    from ansible_collections.converg.verify.plugins.plugin_utils.records import Finding

    decision = verdict.Verdict('PASS', 'one obligation met',
                               findings=[Finding('id', 'device', 'met')])
    assert decision.status == 'FAIL'
    assert decision.codes == ['INTEGRITY_FAILED']
    assert decision.problems == [('INTEGRITY_FAILED', 'verdict has no intent domain')]
    assert decision.summary.startswith('INTEGRITY_FAILED: verdict has no intent domain; scope: ')
    with pytest.raises(ValueError):
        verdict.validate_scope(decision.scope, decision.summary, None, 'FAIL')


@pytest.mark.parametrize('broken', ['missing', 'raises'])
def test_a_broken_category_description_fails_closed(monkeypatch, broken):
    from ansible_collections.converg.verify.plugins.plugin_utils import categories
    from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp
    from test_verdict import established_obligations, observations_for

    def raises(cell):
        raise RuntimeError('broken category')

    monkeypatch.setitem(categories.REGISTRY, 'bgp',
                        replace(bgp.CATEGORY, describe=None if broken == 'missing' else raises))
    items = established_obligations()
    decision = decide_observations(items, observations_for(items), [])
    assert decision.status == 'FAIL'
    assert decision.codes == ['INTEGRITY_FAILED']
    assert ('INTEGRITY_FAILED', 'verdict has no intent domain') in decision.problems
    assert len(decision.findings) == len(items)


@pytest.mark.parametrize('empty', [True, False])
def test_internal_error_fallback_carries_the_obligation_domains(monkeypatch, empty):
    from test_verdict import established_obligations

    def raises(*args):
        raise RuntimeError('broken evaluator')

    monkeypatch.setattr(verdict, '_decide', raises)
    decision = decide_observations([] if empty else established_obligations(), [], [])
    assert decision.codes == ['INTEGRITY_FAILED']
    assert decision.domains == ([] if empty else [
        {'category': 'bgp', 'cell': {'afi': 'ipv4', 'safi': 'unicast', 'vrf': 'default'},
         'obligations': 3, 'proven': 0}])
    verdict.validate_scope(decision.scope, decision.summary, None, 'FAIL')


def widened(decision, dimension="vrf", value="all"):
    """Restate a truthful verdict as though it had covered a wider cell."""
    record = {"status": decision.status, "summary": decision.summary,
              "scope": deepcopy(decision.scope), "failure_codes": decision.codes,
              "preservation": decision.preservation}
    record["scope"]["intent"]["domains"][0]["cell"][dimension] = value
    record["scope"]["intent"]["domain"] = verdict.render_domains(
        record["scope"]["intent"]["domains"])
    base = decision.summary.split("; scope: ", 1)[0]
    record["summary"] = base + "; scope: " + verdict.scope_text(record["scope"])
    return record


def test_a_widened_cell_is_internally_consistent():
    """The widened claim is self-consistent, so only the sealed plan can refute it."""
    decision, _, _ = integrated()
    record = widened(decision)
    assert "all vrf" in record["scope"]["intent"]["domain"]
    verdict.validate_scope(record["scope"], record["summary"],
                           record["preservation"], record["status"])


def test_scope_cannot_claim_a_cell_the_sealed_plan_never_covered(tmp_path, monkeypatch):
    decision, _, _ = integrated()
    truthful = {"status": decision.status, "summary": decision.summary,
                "scope": decision.scope, "failure_codes": decision.codes,
                "preservation": decision.preservation}
    stored_run(tmp_path, widened(decision), plan_from=truthful)
    with pytest.raises(AnsibleError, match="intent domains differ from the sealed plan"):
        action(enforce_action, monkeypatch).run()


def test_enforce_rejects_a_verdict_whose_plan_digest_was_broken(tmp_path, monkeypatch):
    decision, _, _ = integrated()
    record = {"status": decision.status, "summary": decision.summary,
              "scope": decision.scope, "failure_codes": decision.codes,
              "preservation": decision.preservation}
    run = stored_run(tmp_path, record)
    plan = json.loads((run.path / "plan.json").read_text())
    plan["digest"] = "0" * 64
    (run.path / "plan.json").write_text(json.dumps(plan))
    anchor_run(run)
    with pytest.raises(AnsibleError, match="sealed plan integrity failed: digest mismatch"):
        action(enforce_action, monkeypatch).run()


def restated(decision, **changes):
    """Restate a truthful verdict with a tampered intent scope."""
    record = {"status": decision.status, "summary": decision.summary,
              "scope": deepcopy(decision.scope), "failure_codes": decision.codes,
              "preservation": decision.preservation}
    record["scope"]["intent"].update(changes)
    base = decision.summary.split("; scope: ", 1)[0]
    record["summary"] = base + "; scope: " + verdict.scope_text(record["scope"])
    return record


def truthful(decision):
    return {"status": decision.status, "summary": decision.summary, "scope": decision.scope,
            "failure_codes": decision.codes, "preservation": decision.preservation}


def test_scope_cannot_claim_a_device_the_sealed_plan_never_touched(tmp_path, monkeypatch):
    decision, _, _ = integrated()
    devices = [*decision.scope["intent"]["devices"], "ios-99"]
    stored_run(tmp_path, restated(decision, devices=devices), plan_from=truthful(decision))
    with pytest.raises(AnsibleError, match="never touched"):
        action(enforce_action, monkeypatch).run()


def test_scope_cannot_claim_an_obligation_the_sealed_plan_never_carried(tmp_path, monkeypatch):
    decision, _, _ = integrated()
    forged = [f"{index:016x}" for index in range(len(decision.scope["intent"]["obligations"]))]
    record = restated(decision, obligations=forged, proven=forged)
    stored_run(tmp_path, record, plan_from=truthful(decision))
    with pytest.raises(AnsibleError, match="never carried"):
        action(enforce_action, monkeypatch).run()


def test_audit_reports_an_integrity_failure_whose_plan_is_damaged(tmp_path, monkeypatch):
    """decide publishes FAIL when a plan is damaged; audit must report it, not raise."""
    decision, _, _ = integrated()
    failed = replace(decision, status="FAIL", codes=["INTEGRITY_FAILED"],
                     summary="INTEGRITY_FAILED: sealed plan integrity failed")
    run = stored_run(tmp_path, truthful(failed))
    plan = json.loads((run.path / "plan.json").read_text())
    plan["digest"] = "0" * 64
    (run.path / "plan.json").write_text(json.dumps(plan))
    anchor_run(run)

    result = action(enforce_action, monkeypatch, args={"mode": "audit"}).run()
    assert result["converg_status"] == "FAIL"


def test_a_passing_verdict_still_needs_a_verifiable_plan(tmp_path, monkeypatch):
    decision, _, _ = integrated()
    run = stored_run(tmp_path, truthful(decision))
    plan = json.loads((run.path / "plan.json").read_text())
    plan["digest"] = "0" * 64
    (run.path / "plan.json").write_text(json.dumps(plan))
    anchor_run(run)
    with pytest.raises(AnsibleError, match="sealed plan integrity failed: digest mismatch"):
        action(enforce_action, monkeypatch, args={"mode": "audit"}).run()
