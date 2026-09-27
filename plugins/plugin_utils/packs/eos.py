# SPDX-License-Identifier: GPL-3.0-or-later
"""EOS platform identity and transport metadata."""
from ansible_collections.converg.verify.plugins.plugin_utils.contract import Platform
from ansible_collections.converg.verify.plugins.plugin_utils.packs.base import PlatformPack

PLATFORM = Platform(
    platform="arista.eos.eos",
    aliases=("eos",),
    module_prefix="arista.eos.",
    pack_name="converg.verify.eos",
    version="0.1.0",
    read_module="arista.eos.eos_command",
    read_only_actions=("arista.eos.eos_facts",),
)

PACK = PlatformPack(PLATFORM)
