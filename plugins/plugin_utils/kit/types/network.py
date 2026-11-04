# SPDX-License-Identifier: GPL-3.0-or-later
"""Shared network domains. Interface names belong to platform codecs."""
import re
from dataclasses import dataclass, field
from ipaddress import IPv4Address, IPv4Network, ip_address, ip_network

from .base import ValueRefused, ValueType
from .scalars import Digest, IntRange
from .tables import PORT_NAMES, PROTOCOL_NAMES


def family(afi):
    if type(afi) not in (type(None), str, int) or afi not in (None, "ipv4", "ipv6", 4, 6):
        raise ValueError("invalid_address_family")
    return {"ipv4": 4, "ipv6": 6}.get(afi, afi)


@dataclass(frozen=True)
class Host(ValueType):
    afi: object = None

    def __post_init__(self):
        super().__post_init__()
        object.__setattr__(self, "afi", family(self.afi))

    def _normalize(self, value, **kwargs):
        if not isinstance(value, str) or "%" in value:
            raise ValueRefused("invalid_value")
        address = ip_address(value)
        if self.afi is not None and address.version != self.afi:
            raise ValueRefused("invalid_value")
        return str(address)


@dataclass(frozen=True)
class Prefix(Host):
    def _normalize(self, value, **kwargs):
        if not isinstance(value, str) or "%" in value or "/" not in value:
            raise ValueRefused("invalid_value")
        network = ip_network(value, strict=True)
        if self.afi is not None and network.version != self.afi:
            raise ValueRefused("invalid_value")
        return str(network)


@dataclass(frozen=True)
class HostOrName(ValueType):
    def _normalize(self, value, **kwargs):
        try:
            return Host().normalize(value)
        except ValueRefused:
            if (not isinstance(value, str) or len(value) > 253 or re.fullmatch(r"[0-9.]+", value)
                    or not all(re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label)
                               for label in value.split("."))):
                raise ValueRefused("invalid_value") from None
            return value.lower()


@dataclass(frozen=True)
class RouteDistinguisher(ValueType):
    def _normalize(self, value, **kwargs):
        if not isinstance(value, str) or value.count(":") != 1:
            raise ValueRefused("invalid_value")
        admin, assigned = value.split(":")
        if "." in admin:
            admin = Host("ipv4").normalize(admin)
            limit = 65535
        else:
            admin = IntRange(0, 0xFFFFFFFF).normalize(admin)
            limit = 65535 if admin > 65535 else 0xFFFFFFFF
        assigned = IntRange(0, limit).normalize(assigned)
        return f"{admin}:{assigned}"


@dataclass(frozen=True)
class RouteTarget(RouteDistinguisher):
    """The same extended-community forms, as a separate semantic type."""


@dataclass(frozen=True)
class Mask(ValueType):
    def _normalize(self, value, **kwargs):
        value = Host("ipv4").normalize(value)
        # IPv4Network also accepts host masks. Require the netmask spelling.
        mask = str(IPv4Network("0.0.0.0/" + value).netmask)
        if mask != value:
            raise ValueRefused("invalid_value")
        return mask


@dataclass(frozen=True)
class Wildcard(ValueType):
    def _normalize(self, value, **kwargs):
        # ACL wildcards may be non-contiguous; no prefix conversion is implied.
        if not isinstance(value, str):
            raise ValueRefused("invalid_value")
        return str(IPv4Address(value))


@dataclass(frozen=True)
class Port(ValueType):
    protocol: str = "tcp"

    def __post_init__(self):
        super().__post_init__()
        if self.protocol not in ("tcp", "udp"):
            raise ValueError("invalid_port_protocol")

    def _normalize(self, value, *, platform=None, **kwargs):
        if isinstance(value, str):
            value = PORT_NAMES.get(platform, {}).get(self.protocol, {}).get(value, value)
        return IntRange(0, 65535).normalize(value)


@dataclass(frozen=True)
class Protocol(ValueType):
    afi: str = "ipv4"

    def __post_init__(self):
        super().__post_init__()
        if self.afi not in ("ipv4", "ipv6"):
            raise ValueError("invalid_address_family")

    def _normalize(self, value, *, platform=None, **kwargs):
        if isinstance(value, str):
            value = PROTOCOL_NAMES.get(platform, {}).get(self.afi, {}).get(value, value)
        if value == "any":
            return value
        return IntRange(0, 255).normalize(value)


@dataclass(frozen=True)
class VlanId(IntRange):
    lo: int = field(default=1, init=False)
    hi: int = field(default=4094, init=False)


@dataclass(frozen=True)
class ASN(IntRange):
    lo: int = field(default=0, init=False)
    hi: int = field(default=0xFFFFFFFF, init=False)


TextDigest = Digest
