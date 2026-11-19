"""Review-20 synthetic corruptions; measured capture files remain untouched."""
import pytest
from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp
from test_bgp_graceful_timer import (
    CLEAR,
    DIRECT,
    NO_TIMER,
    PEER,
    callback,  # noqa: F401
    decide,
    finding,
    ios_commands,
    ios_plan,
)


def missing_middle():
    lines = DIRECT.splitlines(keepends=True)
    assert 'Graceful Shutdown Timer running' in ''.join(lines[7:34])
    assert '1 active' in lines[6]
    assert 'For address family: IPv4 Unicast' in lines[34]
    return ''.join(lines[:7] + lines[34:])


def replaced(old, new):
    assert NO_TIMER.count(old) == 1
    return NO_TIMER.replace(old, new, 1)


CASES = {
    'missing-capabilities-statistics-timer-block': ('direct_timer', missing_middle()),
    'wrong-tcp-endpoint': ('no_timer', replaced('Foreign host: 10.100.0.2', 'Foreign host: 10.100.0.3')),
    'competing-tcp-state': ('no_timer', replaced('Connection state is ESTAB',
        'Connection state is CLOSED, I/O status: 1, unread input bytes: 0\nConnection state is ESTAB')),
    'mixed-case-tcp-state': ('no_timer', replaced('Connection state is ESTAB',
        'Connection State is CLOSED, I/O status: 1, unread input bytes: 0\nConnection state is ESTAB')),
    'duplicate-foreign-endpoint': ('no_timer', replaced('Foreign host:',
        'Foreign Host: 10.100.0.3, Foreign port: 179\nForeign host:')),
    'trailing-tcp-state': ('no_timer', replaced('Connection is ECN Disabled',
        'Connection State is CLOSED, I/O status: 1, unread input bytes: 0\nConnection is ECN Disabled')),
    'trailing-foreign-endpoint': ('no_timer', replaced('Connection tableid (VRF): 0',
        'Foreign Host: 10.100.0.3, Foreign port: 179\nConnection tableid (VRF): 0')),
    'malformed-tcp-state': ('no_timer', replaced('Connection state is ESTAB, I/O status: 1',
                                               'Connection state is ESTAB, I/O status: unknown')),
    'invalid-foreign-port': ('no_timer', replaced('Foreign port: 33541', 'Foreign port: 0')),
    'invalid-local-endpoint': ('no_timer', replaced('Local host: 10.100.0.1', 'Local host: 999.100.0.1')),
    'established-with-zero-active': ('no_timer', replaced('1 active, is not multisession',
                                                        '0 active, is not multisession')),
}
for label in ('Opens', 'Notifications', 'Updates', 'Keepalives', 'Route Refresh', 'Total'):
    line = next(line for line in NO_TIMER.splitlines(keepends=True) if line.startswith(f'    {label}:'))
    CASES['missing-message-' + label.lower().replace(' ', '-')] = ('no_timer', replaced(line, ''))


@pytest.mark.parametrize('case', sorted(CASES))
def test_review20_corrupt_detail_cannot_prove_timer_absence(case):
    _, text = CASES[case]
    parsed = bgp.parse_neighbor_detail(text)
    assert parsed['neighbors'].get(PEER, {}).get('graceful_timer') != 'none'


@pytest.mark.parametrize('case', sorted(CASES))
def test_review20_corrupt_detail_cannot_pass_claims(callback, case):  # noqa: F811
    capture, text = CASES[case]
    plan = ios_plan(callback, CLEAR)
    assert decide(plan, ios_commands('no_timer')).status == 'PASS'
    intact = decide(plan, ios_commands('direct_timer'))
    assert intact.status == 'FAIL'
    for kind in (bgp.SESSION_ESTABLISHED, bgp.NEIGHBOR_NO_SHUTDOWN_LINE):
        assert finding(intact, plan, kind).status == 'failed'
    result = decide(plan, ios_commands(capture, text))
    assert result.status == 'FAIL', result.summary
    for kind in (bgp.SESSION_ESTABLISHED, bgp.NEIGHBOR_NO_SHUTDOWN_LINE):
        assert finding(result, plan, kind).status != 'met'
