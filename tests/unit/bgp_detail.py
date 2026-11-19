"""The IOS neighbor detail read, for BGP tests whose subject is not the graceful shutdown timer.

An IOS session claim and an IOS no-shutdown-line claim also read `show ip bgp neighbors P`. These
tests answer that read with the complete record ios-01 printed for an Established session with no
timer (`fixtures/bgp_timer/no_timer_detail.txt`, see its provenance). For another neighbor address
or remote AS, only the address and the AS of the header line are changed: SYNTHETIC.
"""
from pathlib import Path

NO_TIMER = (Path(__file__).parent / "fixtures" / "bgp_timer" / "no_timer_detail.txt").read_text()
CAPTURED_PEER, CAPTURED_AS = "10.100.0.2", 65002


def record(peer=CAPTURED_PEER, remote_as=CAPTURED_AS, text=NO_TIMER):
    """The complete no-timer record for one neighbor."""
    header = f"remote AS {CAPTURED_AS}, external link"
    assert header in text
    return text.replace(CAPTURED_PEER, peer).replace(header, f"remote AS {remote_as}, external link")


def no_timer(*peers, remote_as=CAPTURED_AS):
    """The detail read of each neighbor, keyed by the command converg sends."""
    return {f"show ip bgp neighbors {peer}": record(peer, remote_as) for peer in (peers or (CAPTURED_PEER,))}


def for_summary(summary):
    """A no-timer record for each neighbor row of an IOS summary, with the row's own remote AS."""
    rows = [line.split() for line in summary.splitlines()]
    return {f"show ip bgp neighbors {fields[0]}": record(fields[0], int(fields[2])) for fields in rows
            if len(fields) >= 10 and fields[0].count(".") == 3 and fields[2].isdigit()}


def summary_only(monkeypatch):
    """Seal IOS BGP claims on the summary and configuration reads alone, as before the detail read.

    For tests of plan, index and verdict mechanics that count reads, calls or rounds, and for probes
    that replace the category or the parsers: no platform then joins the detail read, so no IOS claim
    seals it or expects its timer. Call it after the probe sets its own IOS binding. The detail read
    and its guards are tested in test_bgp_graceful_timer.py.
    """
    from dataclasses import replace

    from ansible_collections.converg.verify.plugins.plugin_utils import bindings
    from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp
    from ansible_collections.converg.verify.plugins.plugin_utils.packs import ios

    monkeypatch.setattr(bgp, "DETAIL_PLATFORMS", frozenset())
    binding = bindings.get("bgp", ios.PLATFORM.platform)
    monkeypatch.setitem(bindings.REGISTRY, ("bgp", ios.PLATFORM.platform), replace(binding, kind_reads={
        kind: extra for kind, extra in binding.kind_reads.items() if bgp.NEIGHBOR_DETAIL_READ not in extra},
        kind_fields={kind: fields for kind, fields in binding.kind_fields.items() if kind not in bgp.DETAIL_KINDS}))
