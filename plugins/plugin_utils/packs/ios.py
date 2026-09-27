# SPDX-License-Identifier: GPL-3.0-or-later
"""IOS platform identity and transport metadata."""
from ansible_collections.converg.verify.plugins.plugin_utils.contract import Platform
from ansible_collections.converg.verify.plugins.plugin_utils.packs.base import PlatformPack

PLATFORM = Platform(
    platform="cisco.ios.ios",
    aliases=("ios",),
    module_prefix="cisco.ios.",
    pack_name="converg.verify.ios",
    version="0.1.0",
    read_module="cisco.ios.ios_command",
    read_only_actions=("cisco.ios.ios_facts",),
)

PACK = PlatformPack(PLATFORM)
