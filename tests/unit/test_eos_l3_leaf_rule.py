# SPDX-License-Identifier: GPL-3.0-or-later
"""Check the EOS address rows and the address forms its reader cannot verify."""
from ansible_collections.converg.verify.plugins.plugin_utils import planning
from test_vrf_leaf_rule import build, labels, record, sealed, supporting_rows

EOS_L3 = "arista.eos.eos_l3_interfaces"


def eos_addresses(*entries, state="merged"):
    return {**record(1, EOS_L3, {"config": list(entries), "state": state}), "host": "eos-01"}


def test_ipv4_proof_uses_eos_rows_and_withholds_unread_addresses():
    task = eos_addresses({"name": "Loopback1", "ipv4": [
        {"address": "10.0.0.1/24"}, {"address": "10.0.1.1/24", "secondary": True},
        {"address": "10.0.2.1/24", "virtual": True}],
        "ipv6": [{"address": "2001:db8::1/64"}]})
    plan = build(task)
    assert not plan.problems
    assert plan.proof is not None
    coverage = labels(plan, 1)
    for path, field in (("ipv4[0].address", "ipv4"), ("ipv4[1].secondary", "ipv4_secondary")):
        full_path = "config[0]." + path
        assert coverage[1, full_path] == ("verified", None)
        (obligation, row), = supporting_rows(plan, 1, full_path)
        assert (obligation.device, obligation.kind, row.field) == ("eos-01", "vrf_interface.address", field)
    for path in ("ipv4[2].address", "ipv6[0].address"):
        assert coverage[1, "config[0]." + path] == ("unclaimed", "no_reader_for_leaf")
    planning.verify_plan(sealed(plan))
