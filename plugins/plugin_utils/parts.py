# SPDX-License-Identifier: GPL-3.0-or-later
"""Validate stored unreadable parts before they can weaken a finding."""
from ansible_collections.converg.verify.plugins.plugin_utils import bindings, categories, packs
from ansible_collections.converg.verify.plugins.plugin_utils.bindings.part_rules import (
    REASONS,
    SHARED_FIELDS,
)
from ansible_collections.converg.verify.plugins.plugin_utils.records import parts_from_dict


def validate_parts(acquisition, read, platform):
    if 'parts' not in acquisition:
        return
    parts = parts_from_dict(acquisition['parts'])
    fields = set()
    for binding in bindings.declared():
        if binding.platform != platform:
            continue
        category = categories.get(binding.category)
        if any(read.read_id in kind.reads + binding.kind_reads.get(kind.name, ()) for kind in category.kinds):
            fields.update(field.name for field in category.fields)
    shared = any(item.read_id == read.read_id for item in packs.get(platform).shared_reads)
    if shared:
        fields = SHARED_FIELDS.get((platform, read.read_id), frozenset())
        if parts and not fields:
            raise ValueError('INTEGRITY_FAILED: parts-fields-declared: shared read declares no source fields')
    reasons = (REASONS.get((platform, read.read_id), frozenset())
               if read.unreadable_reasons is None else read.unreadable_reasons)
    for part in parts:
        whole = part.key == "" and part.fields is None
        if not whole and (read.key_domain is None or not part.key or not read.key_domain(part.key)):
            raise ValueError('INTEGRITY_FAILED: parts-key-domain: key is outside the sealed read domain')
        if part.reason not in reasons:
            raise ValueError('INTEGRITY_FAILED: parts-reason-declared: reason is not declared for the sealed read')
        if part.fields is not None and not part.fields <= fields:
            raise ValueError('INTEGRITY_FAILED: parts-fields-declared: field is not declared for the read')
        if len(part.text) > read.part_text_limit:
            raise ValueError('INTEGRITY_FAILED: parts-text-limit: text exceeds the parser limit')
