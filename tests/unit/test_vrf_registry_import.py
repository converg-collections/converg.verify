"""The complete binding registry must import with shared VRF namespace reads."""


def test_vrf_shared_reads_import_with_all_namespace_owners():
    from ansible_collections.converg.verify.plugins.plugin_utils import bindings

    platform = 'cisco.ios.ios'
    owner = bindings.get('vrf', platform)
    consumer = bindings.get('vrf_af', platform)
    assert consumer.reads
    for read in consumer.reads:
        assert any(read is owned for owned in owner.reads)
        assert read is bindings.read_for(platform, read.read_id, read.cell)
