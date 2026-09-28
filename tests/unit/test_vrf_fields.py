"""Route distinguisher, route target and prefix canonical forms."""
import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import bindings
from ansible_collections.converg.verify.plugins.plugin_utils.bindings import vrf_fields as f
from ansible_collections.converg.verify.plugins.plugin_utils.bindings.vrf_fields import (
    FieldFormError,
    NonContiguousWildcard,
)
from ansible_collections.converg.verify.plugins.plugin_utils.packs import ios
from ansible_collections.converg.verify.plugins.plugin_utils.packs.base import PackError


@pytest.mark.parametrize(("raw", "expected"), [
    ("65001:101", "65001:101"),
    ("0:1", "0:1"),
    ("65535:4294967295", "65535:4294967295"),
    ("4200000000:65535", "4200000000:65535"),
    ("192.0.2.1:7", "192.0.2.1:7"),
    ("1.10:100", "65546:100"),
    ("0.65535:1", "65535:1"),
])
def test_route_distinguisher_forms(raw, expected):
    assert f.route_distinguisher(raw) == expected


@pytest.mark.parametrize(("raw", "expected"), [
    ("RT:65109:110", "65109:110"),
    ("65109:110", "65109:110"),
    ("RT:192.0.2.1:7", "192.0.2.1:7"),
])
def test_route_target_drops_the_ios_prefix(raw, expected):
    assert f.route_target(raw) == expected


@pytest.mark.parametrize("raw", [
    "", "65001", ":1", "65001:", "065001:1", "65001:01", "65536:65536", "4294967296:1",
    "65535:4294967296", "192.0.2.1:65536", "192.0.2.256:1", "01.2.3.4:1", "1.65536:1",
    "rt:65001:1", "RT:RT:65001:1", " 65001:1", "65001:1 ", "auto", None, 65001,
])
def test_malformed_values_are_refused(raw):
    with pytest.raises(FieldFormError):
        f.route_target(raw)
    with pytest.raises(FieldFormError):
        f.route_distinguisher(raw)


def test_a_route_distinguisher_never_carries_the_rt_prefix():
    with pytest.raises(FieldFormError):
        f.route_distinguisher("RT:65001:1")


@pytest.mark.parametrize(("raw", "expected"), [
    ("10.201.1.0/24", "10.201.1.0/24"),
    ("0.0.0.0/0", "0.0.0.0/0"),
    ("2001:DB8:201:2::/64", "2001:db8:201:2::/64"),
    ("FF00::/8", "ff00::/8"),
])
def test_prefix_forms(raw, expected):
    assert f.prefix(raw) == expected


@pytest.mark.parametrize("raw", [
    "10.201.1.1/24", "10.201.1.0", "10.0.0.0/255.0.0.0", "10.0.0.0/0.255.255.255",
    "10.0.0.0/024", "10.0.0.0/33", "2001:db8::1/64", None,
])
def test_prefixes_with_host_bits_masks_or_no_length_are_refused(raw):
    with pytest.raises(FieldFormError):
        f.prefix(raw)


def test_host_addresses_become_full_length_prefixes():
    assert f.host("10.201.1.1") == "10.201.1.1/32"
    assert f.host("2001:DB8::1") == "2001:db8::1/128"
    with pytest.raises(FieldFormError):
        f.host("10.201.1.1/32")


@pytest.mark.parametrize(("address", "mask", "expected"), [
    ("10.201.1.0", "255.255.255.0", "10.201.1.0/24"),
    ("0.0.0.0", "0.0.0.0", "0.0.0.0/0"),
    ("10.201.1.1", "255.255.255.255", "10.201.1.1/32"),
])
def test_netmasks_become_lengths(address, mask, expected):
    assert f.from_mask(address, mask) == expected


@pytest.mark.parametrize(("address", "mask"), [
    ("10.201.1.0", "0.0.0.255"),
    ("10.201.1.0", "255.0.255.0"),
    ("10.201.1.1", "255.255.255.0"),
    ("10.201.1.0", "255.255.255"),
    ("10.201.1", "255.255.255.0"),
])
def test_wildcards_or_host_bits_given_as_a_netmask_are_refused(address, mask):
    with pytest.raises(FieldFormError):
        f.from_mask(address, mask)


@pytest.mark.parametrize(("address", "wildcard", "expected"), [
    ("10.201.1.0", "0.0.0.255", "10.201.1.0/24"),
    ("10.201.1.1", "0.0.0.0", "10.201.1.1/32"),
    ("0.0.0.0", "255.255.255.255", "0.0.0.0/0"),
])
def test_contiguous_wildcards_become_prefixes(address, wildcard, expected):
    assert f.from_wildcard(address, wildcard) == expected


@pytest.mark.parametrize("wildcard", ["0.0.255.0", "255.255.255.0", "0.255.0.255"])
def test_non_contiguous_wildcards_raise_their_own_error(wildcard):
    with pytest.raises(NonContiguousWildcard):
        f.from_wildcard("10.0.0.0", wildcard)


def test_a_wildcard_prefix_with_host_bits_is_refused():
    with pytest.raises(FieldFormError, match="not a network prefix"):
        f.from_wildcard("10.201.1.1", "0.0.0.255")


def test_interface_addresses_keep_the_host_and_give_the_connected_prefix():
    assert f.interface_address("10.201.1.1", 24) == "10.201.1.1/24"
    assert f.connected_prefix("10.201.1.1/24") == "10.201.1.0/24"
    for address, length in (("10.201.1.1", True), ("10.201.1.1", "24"), ("10.201.1.1", 33),
                            ("010.201.1.1", 24), (None, 24)):
        with pytest.raises(FieldFormError):
            f.interface_address(address, length)
    with pytest.raises(FieldFormError):
        f.connected_prefix("10.201.1.1")
    with pytest.raises(FieldFormError):
        f.connected_prefix("not an address/24")


def test_parser_helpers_turn_refusals_into_pack_errors():
    with pytest.raises(PackError, match="^where: route target"):
        f.checked("where", f.route_target, "bad")
    with pytest.raises(PackError, match="^where: .*not recognised"):
        f.interface(ios.PLATFORM.platform, "NVI0", "where")
    assert f.interface(ios.PLATFORM.platform, "Lo1", "where") == "Loopback1"


def test_no_admission_uses_a_published_sample_as_its_negative_fixture():
    # Published samples are third-party text, not converg lab captures; an
    # admission's negative fixture must be a device capture from the lab.
    fixtures = [admission.negative_fixture for binding in bindings.declared()
                for admission in binding.admissions]
    assert fixtures
    assert not [path for path in fixtures if "published_" in path]
