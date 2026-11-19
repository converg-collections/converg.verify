"""Explicit synthetic timer proof for summary-focused IOS boundary tests.

These tests acquire/test the summary separately. The added no-timer detail is a
fixture at each summary's end, not a claim that another device read occurred.
"""
from dataclasses import replace

from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp
from read_fixtures import bgp_read, detail_read, detail_record


def complete_summary_proof(obligation, summary):
    assert summary.read == bgp_read(obligation.device).read
    declared = detail_read(obligation.device, obligation.peer)
    detail = detail_record(device=obligation.device, peer=obligation.peer, count=len(summary.rounds))
    detail = replace(detail, rounds=tuple(
        replace(sample, timing={
            **source.timing,
            'read_started_monotonic': source.timing['read_ended_monotonic'],
            'read_started_at': source.timing['read_ended_at'],
        })
        for sample, source in zip(detail.rounds, summary.rounds, strict=True)
    ))
    claim = replace(obligation, expected={**obligation.expected, 'graceful_timer': 'none'},
                    reads=(summary.read, declared.read))
    claim = replace(claim, rows=bgp.rows_for(claim))
    return claim, declared, detail
