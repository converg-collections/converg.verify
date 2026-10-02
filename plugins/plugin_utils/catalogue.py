# SPDX-License-Identifier: GPL-3.0-or-later
"""Print admitted attributes, claim kinds and resource states with the evidence each can reach."""
from ansible_collections.converg.verify.plugins.plugin_utils import adapters, bindings
from ansible_collections.converg.verify.plugins.plugin_utils.categories import get, names
from ansible_collections.converg.verify.plugins.plugin_utils.contract import STATE_SEMANTICS
from ansible_collections.converg.verify.plugins.plugin_utils.engine import validate_admission

_LEVELS = ("point", "points", "interval")


def kind_ceiling(category, kind, binding):
    """The strongest evidence a claim kind can reach on one platform, from the declarations.

    It mirrors the verdict's licence: a point kind is read once; a temporal kind reaches an
    interval only when it declares a witness that is the category's preservation witness and
    every read the kind names on this platform is certified and carries that witness.
    Otherwise it is sampled points.
    """
    if not kind.temporal:
        return "point"
    spec = category.preservation
    reads = [read for read in binding.reads if read.read_id in kind.reads]
    if (spec is not None and spec.witness is not None and spec.witness.field == kind.witness
            and reads and all(read.certified and kind.witness in read.witnesses for read in reads)):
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


def render(name):
    category = get(name)
    lines = ["category | platform | attribute | evidence ceiling | human read"]
    for binding in bindings.for_category(name):
        for admission in binding.admissions:
            lines.append(f"{name} | {binding.platform} | {admission.attribute} | "
                         f"{admission_ceiling(category, binding, admission)} | {admission.human_read}")
    lines.append("category | platform | claim kind | reads | evidence ceiling | missing evidence")
    for binding in bindings.for_category(name):
        for kind in category.kinds:
            lines.append(f"{name} | {binding.platform} | {kind.name} | {', '.join(kind.reads)} | "
                         f"{kind_ceiling(category, kind, binding)} | {kind.missing or 'none'}")
    lines.append("category | platform | action | supported states | refused states")
    for binding in bindings.for_category(name):
        lines.extend(state_lines(name, binding))
    return "\n".join(lines)


if __name__ == "__main__":
    for name in names():
        print(render(name))
    print(f"states some action supports: {', '.join(sorted(adapters.supported_states()))}")
