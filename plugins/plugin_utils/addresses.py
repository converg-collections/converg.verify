# SPDX-License-Identifier: GPL-3.0-or-later
"""Address admission for the IPv4-only obligation set."""

from ipaddress import IPv4Address


def is_canonical_ipv4(value: object) -> bool:
    if not isinstance(value, str):
        return False
    try:
        return str(IPv4Address(value)) == value
    except ValueError:
        return False
