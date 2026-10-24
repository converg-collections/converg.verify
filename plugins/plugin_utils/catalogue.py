# SPDX-License-Identifier: GPL-3.0-or-later
"""Print coverage, claim kinds and resource states from their declarations."""
from ansible_collections.converg.verify.plugins.plugin_utils import adapters, bindings
from ansible_collections.converg.verify.plugins.plugin_utils.categories import get, names
from ansible_collections.converg.verify.plugins.plugin_utils.contract import STATE_SEMANTICS
from ansible_collections.converg.verify.plugins.plugin_utils.engine import validate_admission

_LEVELS = ("point", "points", "interval")


def kind_ceiling(category, kind, binding):
    """The strongest evidence licensed by this kind's reads and named source."""
    if not kind.temporal:
        return "point"
    required = kind.reads + binding.kind_reads.get(kind.name, ())
    for cell in {read.cell for read in binding.reads}:
        try:
            reads = [bindings.read_for(binding.platform, rid, cell) for rid in required]
        except ValueError:
            continue
        carrying = [r for r in reads if kind.witness in r.witnesses]
        if kind.witness and all(r.certified for r in reads) and len(carrying) == 1:
            source = bindings.witness_source(binding.platform, carrying[0].read_id, cell, kind.witness)
            if source is not None and source.certified:
                return "interval"
    return "points"


def admission_ceiling(category, binding, admission):
    """An admission's ceiling, never above what the platform's temporal kinds can reach."""
    ceiling = validate_admission(category, binding, admission)
    temporal = [kind_ceiling(category, kind, binding) for kind in category.kinds if kind.temporal]
    lowest = min((ceiling, *temporal), key=_LEVELS.index)
    if lowest != ceiling:
        return f"{lowest} to {ceiling} by claim kind (see the claim kind lines)"
    return ceiling


def state_lines(name, binding):
    """Each action's supported states, and why each other state is refused."""
    lines = []
    for action, adapter in sorted(binding.adapters.items()):
        refused = []
        for state in sorted(set(STATE_SEMANTICS) - set(adapter.states)):
            reason = adapter.state_reasons.get(state)
            if reason is None and not STATE_SEMANTICS[state].admitted_kinds:
                reason = "not admitted by the contract yet"
            refused.append(f"{state}: {reason or 'no reason declared'}")
        lines.append(f"{name} | {binding.platform} | {action} | {', '.join(sorted(adapter.states))} | "
                     + "; ".join(refused))
    return lines


def unclaimed_reset_lines(category, binding):
    """Reset attributes without an admission have no claimed evidence."""
    attributes = {attribute.name for attribute in category.attributes}
    admitted = {admission.attribute for admission in binding.admissions}
    lines = []
    for action, adapter in sorted(binding.adapters.items()):
        resets = set(getattr(adapter, "resets", ()) or ())
        resets.update(getattr(adapter, "process_resets", ()) or ())
        for attribute in sorted((attributes & resets) - admitted):
            lines.append(f"{category.name} | {binding.platform} | {action} | {attribute} | unclaimed")
    return lines


def render(name):
    category = get(name)
    lines = ["category | platform | attribute | evidence ceiling | human read"]
    for binding in bindings.for_category(name):
        for admission in binding.admissions:
            lines.append(f"{name} | {binding.platform} | {admission.attribute} | "
                         f"{admission_ceiling(category, binding, admission)} | {admission.human_read}")
    reset_rows = [line for binding in bindings.for_category(name)
                  for line in unclaimed_reset_lines(category, binding)]
    if reset_rows:
        lines.append("category | platform | action | reset attribute | coverage")
        lines.extend(reset_rows)
    lines.append("category | platform | claim kind | reads | evidence ceiling | missing evidence")
    for binding in bindings.for_category(name):
        for kind in category.kinds:
            # A platform may add reads to a kind; the line names every read the kind decodes.
            reads = kind.reads + binding.kind_reads.get(kind.name, ())
            lines.append(f"{name} | {binding.platform} | {kind.name} | {', '.join(reads)} | "
                         f"{kind_ceiling(category, kind, binding)} | {kind.missing or 'none'}")
    lines.append("category | platform | action | supported states | refused states")
    for binding in bindings.for_category(name):
        lines.extend(state_lines(name, binding))
    return "\n".join(lines)


if __name__ == "__main__":
    for name in names():
        print(render(name))
    print(f"states some action supports: {', '.join(sorted(adapters.supported_states()))}")
