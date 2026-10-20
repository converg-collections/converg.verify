"""Small declared BGP expressions for category and record tests."""
from ansible_collections.converg.verify.plugins.plugin_utils.contract import (
    Assertion,
    AssertionSet,
    SubjectKey,
)


def bgp_intent(device, peer, local_as=None, remote_as=None, present=None, enabled=None,
               activated=None, sources=(), *, cell):
    values = {"local_as": local_as, "remote_as": remote_as, "present": present,
              "enabled": enabled, "activated": activated}
    return AssertionSet("bgp", SubjectKey(device, cell, peer),
                        "arista.eos.eos" if device.startswith("eos") else "cisco.ios.ios",
                        tuple(Assertion(name, value) for name, value in values.items() if value is not None),
                        sources=sources)
