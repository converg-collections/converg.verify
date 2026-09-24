"""Explicit read inputs for tests that exercise observation without sealing a capture."""
from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp
from ansible_collections.converg.verify.plugins.plugin_utils.records import ReadInstance


def bgp_read(device="ios-01", platform=bgp.IOS):
    declared = bgp.CATEGORY.read(platform, bgp.CELL)
    return ReadInstance.create(device, platform, declared.read_id, bgp.CELL, {}, declared.command)


def timing(start=0, end=0):
    return {"read_started_at": "2026-09-23T00:00:00Z", "read_ended_at": "2026-09-23T00:00:00Z",
            "read_started_monotonic": start, "read_ended_monotonic": end}


def record(value, *, device="ios-01", platform=bgp.IOS, count=3, bracket=None, read=None, error=None):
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
    from ansible_collections.converg.verify.plugins.plugin_utils import categories

    reads = {}
    for item in items:
        if item.cell is None:
            continue
        platform = next((categories.platform_for_pack(obs.pack) for obs in observations
                         if obs.device == item.device), bgp.IOS)
        declared = categories.get(item.category).read(platform, item.cell)
        instance = ReadInstance.create(item.device, platform, declared.read_id,
                                       item.cell, {}, declared.command)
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
