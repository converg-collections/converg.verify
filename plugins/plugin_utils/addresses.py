# SPDX-License-Identifier: GPL-3.0-or-later
"""Canonical IP address admission."""

from ipaddress import IPv4Address, IPv6Address


def is_canonical_ipv4(value: object) -> bool:
    if not isinstance(value, str):
        return False
    try:
        return str(IPv4Address(value)) == value
    except ValueError:
        return False


def is_canonical_ipv6(value: object) -> bool:
    if not isinstance(value, str) or "%" in value:
        return False
    try:
        return str(IPv6Address(value)) == value
    except ValueError:
        return False


def is_canonical_ip(value: object) -> bool:
    return is_canonical_ipv4(value) or is_canonical_ipv6(value)
