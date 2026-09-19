# SPDX-License-Identifier: GPL-3.0-or-later
"""Print admitted attributes and their role-derived evidence classes."""
from ansible_collections.converg.verify.plugins.plugin_utils.categories import get
from ansible_collections.converg.verify.plugins.plugin_utils.engine import validate_admission


def render(name="bgp"):
    category = get(name)
    lines = ["category | platform | attribute | evidence ceiling | human read"]
    for admission in category.admissions:
        ceiling = validate_admission(category, admission)
        if admission.attribute == "enabled":
            ceiling += " (Established); points (administrative shutdown)"
        lines.append(f"{name} | {admission.platform} | {admission.attribute} | "
                     f"{ceiling} | {admission.human_read}")
    return "\n".join(lines)


if __name__ == "__main__":
    print(render())
