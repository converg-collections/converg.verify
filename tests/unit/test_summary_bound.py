"""The summary keeps its verdict code and a bounded, counted scope at any domain count."""
import json
import re
from dataclasses import replace
from types import SimpleNamespace

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import (
    bindings,
    categories,
    preservation,
    verdict,
)
from ansible_collections.converg.verify.plugins.plugin_utils import (
    contract as c,
)
from ansible_collections.converg.verify.plugins.plugin_utils.packs import eos, ios
from read_fixtures import preservation_evaluate
from test_contract import declaration
from test_molecule_live_replay import FIXTURES, LIVE_PLATFORMS, WAITING_EOS, WAITING_IOS, replay

CELLS = tuple(c.Cell.from_dict({'partition': name}) for name in ('one', 'two', 'three'))
MARKER = re.compile(r'; and (\d+) more scope clauses? \(see scope\.preservation\)')
CODE = 'STATE_MISMATCH: ios-01 neighbor 10.100.0.2 / state: expected Established'
FIX = 'set the address after the interface joins the VRF'
# The fixed text that ends a cut verdict detail.
CUT_MARKER = ' ... (the full text is in the evidence file)'
CUT = CUT_MARKER + '; scope: '
# The IOS replay decides the Oct 21 recording, whose plan has no proof section.


def register(monkeypatch, count):
    """Register synthetic categories, each declaring three cells on both platforms."""
    base = declaration()
    for number in range(count):
        name = f'synthetic{number:02d}'
        category = replace(base, name=name, preservation=c.PreservationSpec(
            c.Health('healthy', c.Equals(True)), None,
            lambda cell, count=None, name=name: (
                f"{name} subjects outside intent in partition {cell.to_dict()['partition']}")))
        monkeypatch.setitem(categories.REGISTRY, name, category)
        for platform in (eos.PLATFORM.platform, ios.PLATFORM.platform):
            reads = tuple(c.Read(f'{name}.subjects', cell, 'show probe', lambda raw: {}, True, enumerates=True)
                          for cell in CELLS)
            monkeypatch.setitem(bindings.REGISTRY, (name, platform), c.Binding(name, platform, reads, (), {}))


def report_for(monkeypatch, count):
    register(monkeypatch, count)
    context = {'enabled': True, 'started_monotonic': 10.0, 'excluded': {}}
    return preservation_evaluate(context, ['ios-01'], [], [])


def elided(summary):
    match = MARKER.search(summary)
    return int(match.group(1)) if match else 0


def test_twenty_categories_keep_the_code_and_name_the_elision(monkeypatch):
    result = report_for(monkeypatch, 20)
    decision = verdict.Verdict('FAIL', CODE + '; observed state: Idle', codes=['STATE_MISMATCH'],
                               preservation=result)
    full = decision.scope['preservation']
    # Grouping: each synthetic reason appears once, with its cell count.
    for number in range(20):
        assert full.count(f'synthetic{number:02d} subjects') == 1
        assert f'synthetic{number:02d} subjects outside intent in partition one (and 2 more cells)' in full
    assert len(full) > 1024
    assert decision.summary.startswith(CODE)
    assert len(decision.summary) <= verdict.SUMMARY_LIMIT
    count = elided(decision.summary)
    assert count > 0
    clauses = preservation.summary_clauses(result)
    assert decision.summary.endswith('; scope: ' + verdict._scope_text(
        decision.scope, decision.scope['intent']['domain'], clauses.render(count)) + CUT_MARKER)
    assert decision.summary.endswith('0 unclaimed tasks, 0 unclaimed leaves on 0 devices' + CUT_MARKER)
    # The whole verdict text stays, and the fewest clauses give way: one fewer elision would not fit.
    assert decision.summary.startswith(CODE + '; observed state: Idle; scope: ')
    shorter = verdict._scope_text(decision.scope, decision.scope['intent']['domain'], clauses.render(count - 1))
    assert len(CODE + '; observed state: Idle') + len('; scope: ' + shorter + CUT_MARKER) > verdict.SUMMARY_LIMIT
    verdict.validate_scope(decision.scope, decision.summary, result, 'FAIL')


def test_code_survives_a_long_preservation_scope(monkeypatch):
    result = report_for(monkeypatch, 30)
    assert len(preservation.summary_scope(result)) > 2000
    first = 'EVIDENCE_UNAVAILABLE: ' + 'x' * 200
    base = first + '; ' + 'later detail ' * 80
    decision = verdict.Verdict('FAIL', base, codes=['EVIDENCE_UNAVAILABLE'], preservation=result)
    # Too long to show whole: the text is cut at a word, keeps at least the head limit, and says so.
    assert decision.summary.startswith(first + '; later detail')
    assert CUT in decision.summary
    assert len(decision.summary.split('; scope: ', 1)[0]) >= verdict.SUMMARY_HEAD_LIMIT
    assert_whole_words(decision.summary, base.strip())
    assert len(decision.summary) <= verdict.SUMMARY_LIMIT
    assert elided(decision.summary) > 0
    verdict.validate_scope(decision.scope, decision.summary, result, 'FAIL')


def test_a_cause_too_long_to_show_whole_is_cut_at_a_word_beside_the_full_scope():
    result = None
    base = CODE + '; ' + 'later detail ' * 80
    decision = verdict.Verdict('FAIL', base, codes=['STATE_MISMATCH'], preservation=result)
    assert decision.summary.startswith(CODE + '; later detail')
    assert len(decision.summary) <= verdict.SUMMARY_LIMIT
    assert len(decision.summary) > verdict.SUMMARY_LIMIT - len('detail ')
    assert elided(decision.summary) == 0
    assert decision.summary.endswith(CUT + verdict.scope_text(decision.scope))
    assert_whole_words(decision.summary, base.strip())
    verdict.validate_scope(decision.scope, decision.summary, result, 'FAIL')


def test_validator_recomputes_the_bounded_summary():
    decision = verdict.Verdict('FAIL', 'INTEGRITY_FAILED: no trusted plan', codes=['INTEGRITY_FAILED'])
    verdict.validate_scope(decision.scope, decision.summary, None, 'FAIL')
    suffix = decision.summary[decision.summary.index('; scope: '):]
    overlong = 'INTEGRITY_FAILED: ' + 'x' * 1000 + suffix
    with pytest.raises(ValueError, match='summary must display the verdict scope'):
        verdict.validate_scope(decision.scope, overlong, None, 'FAIL')


def test_bound_refuses_a_scope_text_from_other_evidence():
    decision = verdict.Verdict('FAIL', 'INTEGRITY_FAILED: no trusted plan', codes=['INTEGRITY_FAILED'])
    scope = {**decision.scope, 'preservation': 'preservation disabled; not covered: deletions, other cells, other devices'}
    with pytest.raises(ValueError, match='scope differs from preservation evidence'):
        verdict.bounded_summary('INTEGRITY_FAILED: no trusted plan', scope, None)


def test_intent_domains_give_way_last(monkeypatch):
    result = report_for(monkeypatch, 30)
    domains = [{'category': f'synthetic{number:02d}', 'cell': cell.to_dict(), 'obligations': 1, 'proven': 0}
               for number in range(30) for cell in sorted(CELLS)]
    decision = verdict.Verdict('FAIL', CODE, codes=['STATE_MISMATCH'], preservation=result)
    scope = {**decision.scope, 'intent': {**decision.scope['intent'], 'domains': domains,
                                          'domain': verdict.render_domains(domains)}}
    assert len(scope['intent']['domain']) > 1024
    summary = verdict.bounded_summary(CODE, scope, result)
    assert summary.startswith(CODE + '; scope: ')
    assert len(summary) <= verdict.SUMMARY_LIMIT
    clauses = preservation.summary_clauses(result)
    assert f'and {clauses.count} more scope clauses (see scope.preservation)' in summary
    assert re.search(r'and \d+ more domains \(see scope\.intent\.domains\)', summary)
    assert summary == verdict.bounded_summary(summary.split('; scope: ', 1)[0], scope, result)


@pytest.mark.parametrize('status', ['PASS', 'FAIL'])
def test_openshift_scope_survives_a_shortened_mixed_summary(monkeypatch, status):
    from ansible_collections.converg.verify.plugins.plugin_utils.categories import advertisement

    report = report_for(monkeypatch, 20)
    count = int(status == 'PASS')
    domains = [{'category': f'synthetic{number:02d}', 'cell': cell.to_dict(), 'obligations': 1, 'proven': count}
               for number in range(20) for cell in sorted(CELLS)]
    scope = verdict.Verdict('FAIL', CODE, preservation=report).scope
    intent = scope['intent']
    intent.update(domains=domains, domain=verdict.render_domains(domains))
    assert 'external router' not in verdict.bounded_summary(CODE, scope, report)
    domains.insert(0, {'category': 'advertisement', 'cell': advertisement.CELL.to_dict(),
                       'kind': advertisement.REALIZED, 'obligations': 1, 'proven': count})
    keys = [str(i) for i in range(len(domains))]
    intent.update(domain=verdict.render_domains(domains), obligations=keys, proven=keys if count else [])
    base = ('61 obligations met' if count else CODE) + ' detail' * 400
    summary = verdict.bounded_summary(base, scope, report)
    assert len(summary) <= verdict.SUMMARY_LIMIT and CUT_MARKER in summary
    assert 'more domains' in summary
    assert summary.count('OpenShift route checks cover the cluster only. '
                         'Converg did not check this route on the external router.') == 1
    verdict.validate_scope(scope, summary, report, status)


def test_mixed_fail_cannot_move_proof_between_claim_kinds():
    from ansible_collections.converg.verify.plugins.plugin_utils.categories import advertisement
    from ansible_collections.converg.verify.plugins.plugin_utils.records import Finding

    cell = advertisement.CELL.to_dict()
    plan = {'obligations': [
        {'category': 'advertisement', 'kind': kind, 'cell': cell, 'obligation_id': key, 'device': 'sno'}
        for key, kind in [('config', advertisement.CONFIGURED), ('route', advertisement.REALIZED)]]}
    domains = verdict.plan_domains(plan)
    domains[0]['proven'], domains[1]['proven'] = 1, 0
    findings = [Finding('config', 'sno', 'met'), Finding('route', 'sno', 'failed')]
    decision = verdict.Verdict('FAIL', CODE, findings=findings, domains=domains)
    verdict.validate_scope(decision.scope, decision.summary, None, 'FAIL', plan=plan)
    stored = decision.scope['intent']
    stored['domains'][0]['proven'], stored['domains'][1]['proven'] = 0, 1
    stored['domain'] = verdict.render_domains(stored['domains'])
    with pytest.raises(ValueError, match='proof counts'):
        verdict.validate_scope(decision.scope, verdict.bounded_summary(CODE, decision.scope, None),
                               None, 'FAIL', plan=plan)


def swapped(platform, tmp_path):
    """Decide the live observations with the current rules and scope descriptions."""
    decision = replay(platform, tmp_path)
    [finding] = [finding for finding in decision.findings if finding.status == 'failed']
    return decision, f'{finding.code}: {finding.detail}'


def assert_whole_words(summary, base):
    """The verdict text is whole, or a cut that ends at a word and carries the marker."""
    head = summary.split('; scope: ', 1)[0]
    if head == base:
        return
    assert head.endswith(CUT_MARKER), head
    kept = head[:-len(CUT_MARKER)]
    assert base.startswith(kept) and base[len(kept):][:1] in (' ', ';', ','), head


@pytest.mark.parametrize('platform', LIVE_PLATFORMS)
def test_the_swapped_order_line_keeps_the_cause_and_its_fix(platform, tmp_path):
    decision, base = swapped(platform, tmp_path)
    assert FIX in base
    summary = verdict.bounded_summary(base, decision.scope, decision.preservation)
    assert summary.startswith(base + '; scope: '), summary
    assert len(summary) <= verdict.SUMMARY_LIMIT
    # The scope gave way instead, and says so.
    assert elided(summary) > 0
    assert summary.endswith(CUT_MARKER)
    assert summary == verdict.bounded_summary(summary.split('; scope: ', 1)[0], decision.scope, decision.preservation)
    verdict.validate_scope(decision.scope, summary, decision.preservation, 'FAIL')


@WAITING_EOS
def test_the_eos_line_shows_the_explanation_the_live_ios_run_recorded(tmp_path):
    # The IOS replay cannot run until the IOS run is recorded again. Its stored live
    # failure still names the same explanation the EOS replay gives now.
    decision, base = swapped('eos', tmp_path)
    (failure,) = json.loads((FIXTURES / 'swapped_order_ios.json').read_text())['failed_findings']
    assert base == f"{failure['code']}: {failure['detail']}"
    assert_whole_words(verdict.bounded_summary(base, decision.scope, decision.preservation), base)


@WAITING_IOS
def test_both_platforms_show_the_same_explanation(tmp_path):
    heads = set()
    for platform in ('eos', 'ios'):
        decision, base = swapped(platform, tmp_path)
        heads.add(verdict.bounded_summary(base, decision.scope, decision.preservation).split('; scope: ', 1)[0])
    assert len(heads) == 1


@pytest.mark.parametrize('platform', LIVE_PLATFORMS)
def test_a_summary_written_before_still_recomputes(platform, tmp_path):
    decision, _ = swapped(platform, tmp_path)
    stored = json.loads((FIXTURES / f'swapped_order_{platform}.json').read_text())
    (failure,) = stored['failed_findings']
    base = f"{failure['code']}: {failure['detail']}"
    # The legacy format omits the notice, while retaining the current scope and cause.
    legacy = verdict.bounded_summary(base, decision.scope, decision.preservation, evidence_notice=False)
    assert decision.summary.endswith(CUT_MARKER)
    assert CUT_MARKER not in legacy and legacy != decision.summary
    assert legacy.startswith(base + '; scope: ')
    assert FIX in legacy and elided(legacy) > 0
    assert len(legacy) <= verdict.SUMMARY_LIMIT
    assert legacy == verdict.bounded_summary(
        legacy.split('; scope: ', 1)[0], decision.scope, decision.preservation, evidence_notice=False)
    verdict.validate_scope(decision.scope, legacy, decision.preservation, 'FAIL')
    with pytest.raises(ValueError, match='summary must display the verdict scope'):
        verdict.validate_scope(decision.scope, legacy + ' edited', decision.preservation, 'FAIL')


def test_a_long_cause_outranks_the_unclaimed_names():
    cause = CODE + '; ' + ' '.join(f'reason {number} explains the failure in plain words' for number in range(12))
    coverage = [{'sequence': number, 'device': 'core-switch-in-building-north-room-east-rack-upper',
                 'action': 'cisco.ios.ios_config', 'path': None, 'disposition': 'unclaimed',
                 'reason': 'no_adapter_for_action'} for number in range(1, 9)]
    decision = verdict.Verdict('FAIL', cause, codes=['STATE_MISMATCH'], coverage=coverage)
    assert len(cause) + len('; scope: ' + verdict.scope_text(decision.scope)) > verdict.SUMMARY_LIMIT
    assert decision.summary.startswith(cause + '; scope: ')
    assert len(decision.summary) <= verdict.SUMMARY_LIMIT
    assert '8 unclaimed tasks, 0 unclaimed leaves on 1 device' in decision.summary
    assert decision.summary.count('cisco.ios.ios_config') < 5
    assert decision.summary.endswith(CUT_MARKER)
    verdict.validate_scope(decision.scope, decision.summary, None, 'FAIL')


def test_a_cause_longer_than_the_head_limit_stays_whole(monkeypatch):
    result = report_for(monkeypatch, 20)
    cause = 'EVIDENCE_UNAVAILABLE: ' + ' '.join(['the read held no value converg can use'] * 8)
    assert verdict.SUMMARY_HEAD_LIMIT < len(cause) < verdict.SUMMARY_LIMIT // 2
    decision = verdict.Verdict('FAIL', cause, codes=['EVIDENCE_UNAVAILABLE'], preservation=result)
    assert decision.summary.startswith(cause + '; scope: ')
    assert len(decision.summary) <= verdict.SUMMARY_LIMIT
    assert elided(decision.summary) > 0
    verdict.validate_scope(decision.scope, decision.summary, result, 'FAIL')


def test_phrases_group_only_when_category_and_count_match():
    first, second = SimpleNamespace(name='first'), SimpleNamespace(name='second')
    items = [(first, None, 'first in one'), (first, None, 'first in two'), (second, None, 'second in one'),
             (first, 2, '2 first in three'), (first, 3, '3 first in four'), (first, 2, '2 first in five')]
    assert preservation._grouped(items) == (
        'first in one (and 1 more cell)', 'second in one', '2 first in three (and 1 more cell)', '3 first in four')


def test_presence_only_categories_share_one_endpoint_note(monkeypatch):
    monkeypatch.setattr(preservation, 'presence_only_health', lambda category: category.name != 'bgp')
    domains = [(SimpleNamespace(name=name), None) for name in ('vrf_af', 'acl', 'vrf', 'bgp', 'acl')]
    assert preservation._endpoint_summary(domains) == (
        'acl, vrf, vrf_af make no endpoint claim because their health rule is presence only',)
    assert preservation._endpoint_summary(domains[1:2]) == (
        'acl makes no endpoint claim because its health rule is presence only',)
    assert preservation._endpoint_summary(domains[3:4]) == ()


def test_elision_drops_whole_listing_clauses_before_outcomes():
    clauses = preservation.SummaryClauses(
        (('preservation proven for ', ('p1', 'p2'), ' over the change window'),
         ('preservation evaluated for ', ('e1',), '')),
        ('note',), ' (1 vacuous)', ('o1', 'o2'))
    assert clauses.count == 6
    assert clauses.render() == (
        'preservation proven for p1; p2 over the change window; preservation evaluated for e1; note (1 vacuous); o1; o2')
    assert clauses.render(2) == (
        'preservation proven for p1; p2 over the change window; '
        'and 2 more scope clauses (see scope.preservation) (1 vacuous); o1; o2')
    assert clauses.render(3) == (
        'preservation proven for p1 over the change window; '
        'and 3 more scope clauses (see scope.preservation) (1 vacuous); o1; o2')
    assert clauses.render(5) == 'and 5 more scope clauses (see scope.preservation) (1 vacuous); o1'
    for invalid in (-1, 7, True):
        with pytest.raises(ValueError, match='invalid preservation scope elision'):
            clauses.render(invalid)


@pytest.mark.parametrize('base', [
    'EVIDENCE_UNAVAILABLE: ' + 'identifier' * 300,
    'EVIDENCE_UNAVAILABLE: ' + 'word boundary; ' * 100,
])
def test_a_cut_keeps_whole_words_and_recomputes_with_a_large_scope(monkeypatch, base):
    result = report_for(monkeypatch, 30)
    decision = verdict.Verdict('FAIL', base, codes=['EVIDENCE_UNAVAILABLE'], preservation=result)
    assert decision.summary.startswith('EVIDENCE_UNAVAILABLE:')
    assert_whole_words(decision.summary, base.strip())
    assert len(decision.summary) <= verdict.SUMMARY_LIMIT
    verdict.validate_scope(decision.scope, decision.summary, result, 'FAIL')
