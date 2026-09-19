# SPDX-License-Identifier: GPL-3.0-or-later
"""Intent catalogue, keyed by category rather than Ansible action."""


def get(name):
    from ansible_collections.converg.verify.plugins.plugin_utils.categories.bgp import CATEGORY

    if name != CATEGORY.name:
        raise ValueError(f"unknown intent category {name!r}")
    return CATEGORY


def for_pack(name):
    from ansible_collections.converg.verify.plugins.plugin_utils.categories.bgp import CATEGORY

    platforms = {"converg.verify.ios": "cisco.ios.ios", "converg.verify.eos": "arista.eos.eos"}
    if name not in platforms:
        raise ValueError("unknown certified pack")
    return CATEGORY, platforms[name]
