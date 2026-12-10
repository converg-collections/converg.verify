"""Every read states whether it lists every subject of its cell; a lookup never proves a removal."""
import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import bindings, packs, verdict
from ansible_collections.converg.verify.plugins.plugin_utils import (
    contract as c,
)
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import lag_fields as f
from test_lag_category import IOS, captures, clean_spool, item, plan_for, publish  # noqa: F401

I, E, O = 'cisco.ios.ios', 'arista.eos.eos', 'openshift'
DEFAULT_BGP = (('afi', 'ipv4'), ('safi', 'unicast'), ('vrf', 'default'))
OSPF = (('process', '1'), ('protocol', 'ospfv2'), ('vrf', 'default'))
OSPF_TEMPLATE = (('process', '{process}'), ('protocol', 'ospfv2'), ('vrf', '{vrf}'))
OSPFV3_IOS = (('process', '1'), ('protocol', 'ospfv3'), ('vrf', 'default'))
OSPFV3_EOS = (('process', '0'), ('protocol', 'ospfv3'), ('vrf', 'default'))
V4, V6 = (('afi', 'ipv4'),), (('afi', 'ipv6'),)
VRF_CELLS = ((),) + tuple((('afi', afi), ('safi', safi)) for afi in ('ipv4', 'ipv6')
                        for safi in ('multicast', 'unicast'))
ADVERTISEMENTS = ('routeadvertisements', 'frrconfigurations', 'frrnodestates', 'bgpsessionstates', 'nodes')
# One row per declared read: what the command lists decides the value.
AUDIT = {
    (I, 'bgp.summary', DEFAULT_BGP): True,  # every neighbor of the default VRF IPv4 unicast table
    (E, 'bgp.summary', DEFAULT_BGP): True,
    (E, 'bgp.summary', (('afi', 'ipv4'), ('safi', 'unicast'), ('vrf', '{vrf}'))): True,  # every neighbor of the VRF
    (E, 'bgp.summary', (('afi', 'ipv6'), ('safi', 'unicast'), ('vrf', '{vrf}'))): True,
    # Every configured peer of the VRF, activated or not, in every family.
    **{(E, 'bgp.activation', (('afi', afi), ('safi', 'unicast'), ('vrf', vrf))): True
       for afi in ('ipv4', 'ipv6') for vrf in ('default', '{vrf}')},
    # The router bgp block prints every configured neighbor of every VRF.
    (I, 'bgp.config', DEFAULT_BGP): True, (E, 'bgp.config', DEFAULT_BGP): True,
    (I, 'bgp.neighbor_detail', DEFAULT_BGP): False,  # a lookup of the claim's own neighbor only
    **{(E, 'bgp.config', (('afi', afi), ('safi', 'unicast'), ('vrf', '{vrf}'))): True for afi in ('ipv4', 'ipv6')},
    (I, 'ospf.interface', OSPF): True,  # every OSPF interface of every process
    (I, 'ospf.neighbor', OSPF): True,
    (I, 'ospf.process', OSPF): True,  # every process block
    (I, 'ospf.interface', OSPF_TEMPLATE): True,  # every interface of the process the cell names
    (I, 'ospf.neighbor', OSPF_TEMPLATE): True,  # every neighbor of that process
    (I, 'ospf.process', OSPF_TEMPLATE): True,  # the cell's one process, or the device saying it has none
    (E, 'ospf.interface', OSPF): True,
    (E, 'ospf.neighbor', OSPF): True,
    (E, 'ospf.process', OSPF): True,
    (E, 'ospf.interface', OSPF_TEMPLATE): True,  # every interface of the VRF's instances
    (E, 'ospf.neighbor', OSPF_TEMPLATE): True,  # every neighbor of the VRF's instances
    (E, 'ospf.process', OSPF_TEMPLATE): True,  # every process of the VRF
    (I, 'ospf.process', OSPFV3_IOS): True,  # process 1 in the default VRF, including its absence
    (I, 'ospf.interface', OSPFV3_IOS): True,  # every OSPFv3 interface of every process
    (I, 'ospf.neighbor', OSPFV3_IOS): True,  # every neighbor of the one process the header names
    (E, 'ospf.process', OSPFV3_EOS): True,  # instance 0 in the default VRF, including its absence
    (E, 'ospf.interface', OSPFV3_EOS): True,  # every interface of the default VRF's instance 0
    (E, 'ospf.neighbor', OSPFV3_EOS): True,  # every neighbor of the default VRF's instance 0
    (I, 'acl.list', V4): True, (I, 'acl.list', V6): True,  # every list of the family
    (I, 'acl.config', V4): True, (I, 'acl.config', V6): True,  # every access-list block in the configuration
    (E, 'acl.list', V4): True, (E, 'acl.list', V6): True,
    (I, 'acl_attachment.slots', ()): True,  # every interface line with its filter lines
    (E, 'acl_attachment.summary4', ()): True, (E, 'acl_attachment.summary6', ()): True,  # every list and its interfaces
    **{(platform, read, ()): True for platform in (I, E)  # every group, port, partner, the system, every port
       for read in (f.SUMMARY_READ, f.LACP_INTERNAL_READ, f.LACP_NEIGHBOR_READ, f.SYS_ID_READ, f.COUNTERS_READ)},
    (I, f.BUNDLE_MEMBERS_READ, ()): False,  # one bundle's members, keyed by the intended bundle
    **{(O, 'advertisement.' + kind, DEFAULT_BGP): True for kind in ADVERTISEMENTS},  # cluster LIST of every object
    # every prefix the speaker sent, every path for the prefix, every BGP RIB entry
    **{(E, 'advertisement.' + name, DEFAULT_BGP): True for name in ('received', 'path', 'rib')},
    **{(I, 'vrf.table', cell): True for cell in VRF_CELLS},  # every VRF with every address family
    **{(I, 'vrf.config', cell): True for cell in VRF_CELLS},  # every VRF definition block with its families
    (I, 'vrf.ip_interface', ()): True,  # every interface with its VRF
    (I, 'vrf.ip_interface6', ()): True,  # every interface with IPv6 enabled; one missing holds no IPv6 address
    (I, 'vrf.ipv6_config', ()): True,  # every interface header of the configuration
    (I, 'vrf.interfaces', ()): True,  # every interface a VRF holds; one missing is in the default VRF
    (E, 'vrf.table', ()): True,  # every VRF
    (E, 'vrf.config', ()): True,  # every vrf instance block
    (E, 'vrf.interfaces', ()): True,  # every routed interface with its VRF
    # One VRF's connected routes; they list no interface, so a missing member is not absence.
    **{(platform, read, ()): False for platform in (I, E) for read in ('vrf.connected', 'vrf.connected6')},
}
# Shared platform reads never enumerate: the registry refuses one that does.
SHARED = {(I, 'platform.clock'), (I, 'platform.interfaces'), (E, 'platform.clock'), (E, 'platform.interfaces'),
          (O, 'platform.identity')}


def test_every_declared_read_has_its_audited_enumeration():
    declared = {(binding.platform, read.read_id, read.cell.dimensions): read.enumerates
                for binding in bindings.declared() for read in binding.reads}
    assert declared == AUDIT
    shared = {(platform, read.read_id): read.enumerates
              for platform, pack in packs.REGISTRY.items() for read in pack.shared_reads}
    assert shared == dict.fromkeys(SHARED, False)


def test_a_read_must_declare_enumeration():
    arguments = ('probe.read', c.Cell(), 'show probe', lambda raw: {}, True)
    with pytest.raises(TypeError, match='enumerates'):
        c.Read(*arguments)
    for value in (None, 1, 'yes'):
        with pytest.raises(TypeError, match='must declare whether it enumerates its cell'):
            c.Read(*arguments, enumerates=value)
    assert c.Read(*arguments, enumerates=False).enumerates is False


def lookup(enumerates, source):
    return c.Read('probe.read', c.Cell(), 'show probe {name}', lambda raw: {}, True, enumerates=enumerates,
                  parameters=('name',), domains={'name': str.isidentifier}, sources={'name': source})


def test_only_a_lookup_keyed_by_the_subject_or_its_intent_refutes_a_missing_subject():
    assert verdict._lists_subject(lookup(False, 'key'))
    assert verdict._lists_subject(lookup(False, 'attribute:bundle'))
    assert verdict._lists_subject(lookup(True, 'key'))
    plain = c.Read('probe.read', c.Cell(), 'show probe', lambda raw: {}, True, enumerates=False)
    assert not verdict._lists_subject(plain)
    cell = c.Cell.from_dict({'vrf': '{vrf}'})
    scoped = c.Read('probe.read', cell, 'show probe vrf {vrf}', lambda raw: {}, True, enumerates=False,
                    parameters=('vrf',), domains={'vrf': str.isidentifier})
    assert not verdict._lists_subject(scoped)


@pytest.mark.parametrize('kind', ['member.mode', 'member.bundled'])
def test_a_member_missing_from_its_bundle_is_a_state_mismatch(monkeypatch, tmp_path, kind):
    assert bindings.declared_read(IOS, f.BUNDLE_MEMBERS_READ).enumerates is False
    plan = plan_for(monkeypatch, IOS, [item(IOS, kind, 'GigabitEthernet9', {'mode': 'active'})])
    assert 'show interfaces Port-channel5 etherchannel' in {read.command for read in plan.reads}
    result, _ = publish(monkeypatch, tmp_path, plan, captures(IOS), 'FAIL', 'missing-member-' + kind)
    assert result.codes[0] == 'STATE_MISMATCH' and 'INTEGRITY_FAILED' not in result.codes
    assert 'GigabitEthernet9 is absent from the required LAG read' in result.summary

