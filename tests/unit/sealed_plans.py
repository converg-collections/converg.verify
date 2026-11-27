"""Obligations as seal stores them, for tests that write intents by hand.

Both decision boundaries rebuild the obligations from the stored intents and refuse any that
differ. A test whose subject is a later step writes the intent and takes its obligations from
here, so the obligations are exactly the ones seal would store.
"""
from dataclasses import replace

from ansible_collections.converg.verify.plugins.plugin_utils import (
    bindings,
    categories,
    obligations,
)
from ansible_collections.converg.verify.plugins.plugin_utils.records import ReadInstance


def claim_reads(item, platform):
    """The reads planning seals for one claim: its kind's reads, then the platform's additions.

    A read with a parameter is sealed for the claim's own subject. A platform identity read is
    not added.
    """
    kind = categories.get(item.category).kind(item.kind)
    binding = bindings.get(item.category, platform)
    found = []
    for read_id in kind.reads + (binding.kind_reads.get(kind.name, ()) if binding else ()):
        declared = bindings.read_for(platform, read_id, item.cell)
        parameters = declared.arguments(item.subject, None) if declared.parameters else {}
        found.append(ReadInstance.create(item.device, platform, declared.read_id, item.cell, parameters,
                                         declared.command_for(parameters, item.cell)))
    return found


def sealed(intents, required_samples=3):
    """Return the obligations seal derives from these intents, each naming the reads planning seals for it."""
    platforms = {item.device: item.platform for item in intents}
    return [replace(item, reads=tuple(read.read for read in claim_reads(item, platforms[item.device])))
            for item in obligations.sealed(intents, required_samples)]


def sealed_reads(intents, required_samples=3):
    """Every read the derived obligations name, once each, in the order they first name it."""
    platforms = {item.device: item.platform for item in intents}
    found = {}
    for item in obligations.sealed(intents, required_samples):
        for read in claim_reads(item, platforms[item.device]):
            found.setdefault(read.read, read)
    return list(found.values())


def ios_neighbor(device="ios-01", peer="10.100.0.2", local_as=65001, remote_as=65002):
    """The intent a merged IOS task stores for one neighbor with a remote AS.

    It derives the process, neighbor and session claims of that neighbor.
    """
    from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp
    from assertion_fixtures import bgp_intent

    return bgp_intent(device, peer, local_as=local_as, remote_as=remote_as, present=True, sources=(1,),
                      cell=bgp.CELL)


def neighbor_body(observations, required_samples=3):
    """Return the artifact body of the IOS neighbor intent with these observations, and its session claim."""
    from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp

    intents = [ios_neighbor()]
    derived = sealed(intents, required_samples)
    body = {"intent": [item.to_dict() for item in intents],
            "reads": [read.to_dict() for read in sealed_reads(intents, required_samples)],
            "obligations": [item.to_dict() for item in derived],
            "observations": [item.to_dict() for item in observations], "required_samples": required_samples}
    return body, next(item for item in derived if item.kind == bgp.SESSION_ESTABLISHED)


def relabelled_omega(name, kinds=None):
    """Derive claims for a synthetic copy of the BGP category, as its own omega.

    The copy derives the BGP claims of its intents under its own name. Each claim id also covers
    the name, so two copies never share an id. `kinds`, when given, keeps only those claim kinds.
    """
    import hashlib

    from ansible_collections.converg.verify.plugins.plugin_utils.categories import bgp

    def omega(intents):
        rows = categories.get(name).rows
        for item in bgp.omega([replace(intent, category=bgp.CATEGORY.name) for intent in intents]):
            if kinds is not None and item.kind not in kinds:
                continue
            identity = hashlib.sha256(repr((name, item.obligation_id)).encode()).hexdigest()[:16]
            claim = replace(item, obligation_id=identity, category=name)
            yield replace(claim, rows=rows(claim))

    return omega
