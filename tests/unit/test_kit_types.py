"""Synthetic values exercise the unused kit value contracts."""
from dataclasses import FrozenInstanceError

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils.kit import types as t


@pytest.mark.parametrize("kind,raw,expected,bad", [
    (t.IntRange(-2, 10), "10", 10, True),
    (t.Enum(("up", "down")), "up", "up", "unknown"),
    (t.Pattern(r"[a-z]+", ("abc",)), "abc", "abc", "ABC"),
    (t.RangeList(1, 100, {}), "3,1-2,2", (1, 2, 3), "100-101"),
    (t.HostOrName(), "Router.Example", "router.example", "bad name"),
    (t.Host(), "2001:0db8::1", "2001:db8::1", "hostname"),
    (t.Host("ipv4"), "192.0.2.1", "192.0.2.1", "::1"),
    (t.Prefix(), "2001:0db8::/32", "2001:db8::/32", "192.0.2.1/24"),
    (t.Text(10), "hello", "hello", "x" * 11),
    (t.RouteDistinguisher(), "065000:01", "65000:1", "65536:65536"),
    (t.RouteTarget(), "192.0.2.1:12", "192.0.2.1:12", "192.0.2.1:65536"),
    (t.Mask(), "255.255.255.0", "255.255.255.0", "255.0.255.0"),
    (t.Wildcard(), "0.0.0.255", "0.0.0.255", "256.0.0.0"),
    (t.Port(), "443", 443, 65536),
    (t.Protocol(), "6", 6, 256),
    (t.VlanId(), "4094", 4094, 4095),
    (t.ASN(), "4294967295", 4294967295, 4294967296),
])
def test_domain_normalization_and_device_parts(kind, raw, expected, bad):
    assert kind.normalize(raw) == expected
    assert kind.check(expected)
    assert kind.device(raw, "synthetic") == expected
    assert kind.render(expected) is not None
    assert not kind.check(bad)
    with pytest.raises(t.ValueRefused):
        kind.normalize(bad)
    assert kind.device(bad, "synthetic") == t.UnreadablePart("unknown_word")
    with pytest.raises(FrozenInstanceError):
        kind.display = t.NEVER


@pytest.mark.parametrize("kind", [
    t.IntRange(0, 100), t.Enum(("********",)), t.Pattern(".*", ("ok",)),
    t.RangeList(1, 100, {}), t.HostOrName(), t.Host(), t.Prefix(), t.Text(100),
    t.Digest(), t.Secret(), t.RouteTarget(), t.RouteDistinguisher(), t.Mask(),
    t.Wildcard(), t.Port(), t.Protocol(), t.VlanId(), t.ASN(),
    t.Codec(t.HookRef("identity"), t.HookRef("valid")),
])
def test_all_normalizers_refuse_masked_text(kind):
    with pytest.raises(t.ValueRefused, match="masked_value"):
        kind.normalize("********")
    assert not kind.check("********")
    assert kind.device("********", "synthetic") == t.UnreadablePart("masked_value")


def test_secret_cannot_be_shown_or_hashed():
    for display in (t.DIGEST, t.SHOWN):
        with pytest.raises(ValueError, match="secret_display"):
            t.Secret(display=display)
    secret = t.Secret()
    assert secret.display is t.NEVER
    assert not secret.check("SYNTHETIC_PRIVATE_VALUE")
    with pytest.raises(t.ValueRefused, match="secret_leaf") as error:
        secret.normalize("SYNTHETIC_PRIVATE_VALUE")
    assert "SYNTHETIC_PRIVATE_VALUE" not in str(error.value)
    assert secret.render("SYNTHETIC_PRIVATE_VALUE") is None
    assert secret.device("SYNTHETIC_PRIVATE_VALUE", "synthetic") == t.UnreadablePart("secret_leaf")


def test_digest_is_for_free_text_and_preserves_only_the_digest():
    digest = t.Digest()
    value = digest.normalize("synthetic description")
    assert digest.display is t.DIGEST
    assert digest.check(value)
    assert digest.render(value) == value
    assert "description" not in value
    assert t.TextDigest().normalize("synthetic description") == value
    with pytest.raises(ValueError, match="digest_requires_text"):
        t.IntRange(0, 10, display=t.DIGEST)


def test_text_with_digest_display_keeps_only_the_digest():
    kind = t.Text(30, display=t.DIGEST)
    value = kind.normalize("synthetic description")
    assert value == t.Digest().normalize("synthetic description")
    assert kind.check(value)
    assert kind.render(value) == value
    assert not kind.check("synthetic description")


@pytest.mark.parametrize("factory", [
    lambda: t.VlanId(lo=0, hi=65535), lambda: t.ASN(lo=-1), lambda: t.Host(4.0),
])
def test_shared_domains_cannot_be_widened(factory):
    with pytest.raises((TypeError, ValueError)):
        factory()


def test_platform_name_tables_do_not_guess_unknown_words():
    assert t.Port("tcp").device("www", "cisco.ios.ios") == 80
    assert t.Port("udp").device("ntp", "arista.eos.eos") == 123
    assert t.Protocol("ipv4").device("icmp", "arista.eos.eos") == 1
    assert t.Protocol("ipv6").device("icmp", "cisco.ios.ios") == 58
    for kind in (t.Port(), t.Protocol()):
        for platform, word in (("unknown", "tcp"), ("cisco.ios.ios", "unknown")):
            assert kind.device(word, platform) == t.UnreadablePart("unknown_word")
        with pytest.raises(t.ValueRefused):
            kind.normalize("unknown", platform="cisco.ios.ios")


def test_range_forms_and_codec_refs_are_explicit():
    kind = t.RangeList(1, 10, {"synthetic": t.RangeForm(";", ":")})
    assert kind.device("1:3;5", "synthetic") == (1, 2, 3, 5)
    assert kind.device("1:3;5", "other") == t.UnreadablePart("unknown_word")
    codec = t.Codec(t.HookRef("fold"), t.HookRef("valid"))
    hooks = {"fold": str.lower, "valid": lambda v: v in ("up", "down")}
    assert codec.normalize("UP", hooks=hooks) == "up"
    assert codec.check("up", hooks=hooks)
    assert codec.device("new", "synthetic", hooks=hooks) == t.UnreadablePart("unknown_word")
    with pytest.raises(t.ValueRefused, match="codec_unavailable"):
        codec.normalize("UP")
    with pytest.raises(t.ValueRefused, match="masked_value"):
        codec.normalize({"nested": ["********"]}, hooks=hooks)


@pytest.mark.parametrize("factory", [
    lambda: t.IntRange(10, 1), lambda: t.IntRange(True, 10),
    lambda: t.Enum(()), lambda: t.Pattern("[", ("x",)),
    lambda: t.Pattern("[a-z]+", ("1",)), lambda: t.Text(-1),
    lambda: t.Host("other"), lambda: t.Prefix(5), lambda: t.RangeForm(",", ","),
    lambda: t.Port("other"), lambda: t.Protocol("other"),
])
def test_constructor_domains(factory):
    with pytest.raises(ValueError):
        factory()
