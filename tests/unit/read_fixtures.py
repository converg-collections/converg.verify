"""Explicit read inputs for tests that exercise observation without sealing a capture."""
from ansible_collections.converg.verify.plugins.plugin_utils import bindings
from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp
from ansible_collections.converg.verify.plugins.plugin_utils.packs import ios
from ansible_collections.converg.verify.plugins.plugin_utils.records import ReadInstance


def bgp_read(device="ios-01", platform=ios.PLATFORM.platform):
    declared = bindings.read_for(platform, "bgp.summary", bgp.CELL)
    return ReadInstance.create(device, platform, declared.read_id, bgp.CELL, {}, declared.command)


def detail_read(device="ios-01", peer="10.100.0.2"):
    """The IOS neighbor detail read of one neighbor, as planning seals it for a session claim."""
    declared = bindings.read_for(ios.PLATFORM.platform, bgp.NEIGHBOR_DETAIL_READ, bgp.CELL)
    parameters = {"peer": peer}
    return ReadInstance.create(device, ios.PLATFORM.platform, declared.read_id, bgp.CELL, parameters,
                               declared.command_for(parameters, bgp.CELL))


def detail_value(peer="10.100.0.2", remote_as=65002):
    """The parsed complete no-timer record of one neighbor (see bgp_detail.py for its source)."""
    import bgp_detail

    declared = bindings.read_for(ios.PLATFORM.platform, bgp.NEIGHBOR_DETAIL_READ, bgp.CELL)
    return declared.parse(bgp_detail.record(peer, remote_as))


def detail_record(peer="10.100.0.2", *, device="ios-01", count=3, bracket=None, remote_as=65002):
    """An observation of one neighbor's detail read with no timer, for tests whose subject is not it."""
    return record(detail_value(peer, remote_as), device=device, count=count, bracket=bracket,
                  read=detail_read(device, peer))


def timing(start=0, end=0):
    return {"read_started_at": "2026-09-23T00:00:00Z", "read_ended_at": "2026-09-23T00:00:00Z",
            "read_started_monotonic": start, "read_ended_monotonic": end}


def record(value, *, device="ios-01", platform=ios.PLATFORM.platform, count=3, bracket=None, read=None, error=None):
    from ansible_collections.converg.verify.plugins.plugin_utils import packs
    from ansible_collections.converg.verify.plugins.plugin_utils.records import (
        Acquisition,
        Observation,
    )

    declared = read or bgp_read(device, platform)
    pack = packs.for_platform(platform)
    return Observation(declared.read, device, pack.name, pack.version,
                       tuple(Acquisition(n, value, timing() if bracket is None else bracket)
                             for n in range(count)), error)


def reads_for(items, observations=()):
    from ansible_collections.converg.verify.plugins.plugin_utils import categories, packs

    reads = {}
    for item in items:
        if item.cell is None:
            continue
        platform = next((packs.for_pack(obs.pack).platform for obs in observations
                         if obs.device == item.device), ios.PLATFORM.platform)
        category = categories.get(item.category)
        try:
            kind = category.kind(item.kind)
            binding = bindings.get(category.name, platform)
            read_ids = kind.reads + (binding.kind_reads.get(kind.name, ()) if binding else ())
        except ValueError:
            # A test of an undeclared kind reads what its category's kinds read.
            read_ids = tuple(dict.fromkeys(r for kind in category.kinds for r in kind.reads))
        for read_id in read_ids:
            declared = bindings.read_for(platform, read_id, item.cell)
            # A read with a parameter is sealed for the claim's own subject, as planning seals it.
            parameters = declared.arguments(item.subject, None) if declared.parameters else {}
            instance = ReadInstance.create(item.device, platform, declared.read_id, item.cell, parameters,
                                           declared.command_for(parameters, item.cell))
            reads[instance.read] = instance
    return list(reads.values())


def index_for(items, observations, reads=None):
    from dataclasses import replace

    from ansible_collections.converg.verify.plugins.plugin_utils.facts import FactIndex

    reads = reads_for(items, observations) if reads is None else reads
    bound = [replace(item, reads=item.reads or tuple(
        read.read for read in reads if read.device == item.device and read.cell == item.cell))
             for item in items]
    return bound, FactIndex(reads, observations, bound)


def decide_observations(items, observations, problems, coverage=None, *, policy=None):
    from ansible_collections.converg.verify.plugins.plugin_utils import planning, verdict

    bound, index = index_for(items, observations)
    return verdict.decide(bound, index, problems, coverage, policy=policy or planning.SamplingPolicy())


def preservation_evaluate(context, devices, observations, obligations, *, policy=None):
    from ansible_collections.converg.verify.plugins.plugin_utils import planning, preservation
    policy = policy or planning.SamplingPolicy()
    bound, index = index_for(obligations, observations)
    return preservation.evaluate(context, devices, index, bound, policy)


def substitute_parse(monkeypatch, platform, parse, *, category="bgp", reads=None):
    """Replace each selected read's parser, retaining shared declaration identity.

    The substituted parser stands for the selected reads alone, so an IOS session claim then reads
    the summary only, not the neighbor detail (bgp_detail.summary_only). Other kind reads stay.
    """
    from dataclasses import replace

    import bgp_detail

    binding = bindings.get(category, platform)
    selected = binding.reads if reads is None else tuple(reads)
    replacements = {id(read): replace(read, parse=parse) for read in selected}
    for key, candidate in tuple(bindings.REGISTRY.items()):
        current = selected if candidate is binding else candidate.reads
        changed = tuple(replacements.get(id(read), read) for read in current)
        if candidate is binding or any(a is not b for a, b in zip(changed, current)):
            monkeypatch.setitem(bindings.REGISTRY, key, replace(candidate, reads=changed))
    monkeypatch.setattr(bindings, "_READ_REGISTRY", bindings._build_read_registry(bindings.REGISTRY))
    bgp_detail.summary_only(monkeypatch)
    return bindings.get(category, platform)
