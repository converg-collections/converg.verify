"""Review-19 synthetic corruptions of measured detail; never invented lab evidence."""
import pytest
from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp
from test_bgp_graceful_timer import (
    CLEAR,
    DIRECT,
    HEADER,
    NO_TIMER,
    PEER,
    callback,  # noqa: F401
    decide,
    finding,
    ios_commands,
    ios_plan,
)


def changed(old, new):
    assert old in NO_TIMER
    return NO_TIMER.replace(old, new, 1)


FRAGMENT = '\n'.join(line for line in DIRECT.splitlines()
                     if line.startswith(('BGP neighbor is ', '  BGP state = ', 'TCP Semaphore'))) + '\n'
CORRUPT = {
    'header-state-footer-fragment': FRAGMENT,
    'mixed-case-extra-state': HEADER + '  BGP State = Idle\n' + NO_TIMER[len(HEADER):],
    'mixed-case-extra-header': HEADER + 'BGP Neighbor is 10.100.0.3,  remote AS 65002, external link\n'
                               + NO_TIMER[len(HEADER):],
    'established-down': changed('Established, up for', 'Established, down for'),
    'established-no-tcp': changed(next(line for line in NO_TIMER.splitlines() if line.startswith('TCP Semaphore')),
                                  '  No active TCP connection'),
    'header-vrf-suffix': changed('remote AS 65002, external link', 'remote AS 65002, vrf RED, external link'),
    'unknown-header-suffix': changed('remote AS 65002, external link', 'remote AS 65002, unexpected, external link'),
    'body-vrf-marker': HEADER + 'VRF: RED\n' + NO_TIMER[len(HEADER):],
    'wrong-address-family': changed('For address family: IPv4 Unicast', 'For address family: IPv6 Unicast'),
    'extra-address-family': changed(' For address family: IPv4 Unicast',
                                    ' For address family: IPv4 Unicast\n For address family: IPv6 Unicast'),
}


@pytest.mark.parametrize('case', sorted(CORRUPT))
def test_review19_corrupt_detail_never_proves_timer_absence(case):
    parsed = bgp.parse_neighbor_detail(CORRUPT[case])
    assert parsed['neighbors'].get(PEER, {}).get('graceful_timer') != 'none'


@pytest.mark.parametrize('case', sorted(CORRUPT))
def test_review19_corrupt_detail_cannot_pass_either_claim(callback, case):  # noqa: F811
    plan = ios_plan(callback, CLEAR)
    # Establish that the actual measured no-timer control is still usable.
    assert decide(plan, ios_commands('no_timer')).status == 'PASS'
    decision = decide(plan, ios_commands('no_timer', CORRUPT[case]))
    assert decision.status == 'FAIL', decision.summary
    for kind in (bgp.SESSION_ESTABLISHED, bgp.NEIGHBOR_NO_SHUTDOWN_LINE):
        assert finding(decision, plan, kind).status != 'met'


def test_review19_intact_running_capture_still_refutes_both_claims(callback):  # noqa: F811
    plan = ios_plan(callback, CLEAR)
    decision = decide(plan, ios_commands('direct_timer'))
    assert decision.status == 'FAIL'
    for kind in (bgp.SESSION_ESTABLISHED, bgp.NEIGHBOR_NO_SHUTDOWN_LINE):
        result = finding(decision, plan, kind)
        assert (result.status, result.code) == ('failed', 'STATE_MISMATCH')
