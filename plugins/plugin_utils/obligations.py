# SPDX-License-Identifier: GPL-3.0-or-later
"""Derive obligation groups through the intent category catalogue."""


class ObligationIdCollision(Exception):
    """Different obligations produced the same stable identifier."""


class ObligationDerivationError(Exception):
    """Intent is incomplete or contradictory and cannot become obligations."""


def derive(intents):
    groups = {}
    from ansible_collections.converg.verify.plugins.plugin_utils import bindings
    from ansible_collections.converg.verify.plugins.plugin_utils.categories import get
    from ansible_collections.converg.verify.plugins.plugin_utils.contract import AssertionSet
    from ansible_collections.converg.verify.plugins.plugin_utils.engine import validate_assertions

    for item in intents:
        try:
            name = item.category
        except AttributeError as error:
            raise ObligationDerivationError(f"intent {item!r} has no category") from error
        if not isinstance(name, str) or not name:
            raise ObligationDerivationError(f"intent {item!r} has no category")
        if isinstance(item, AssertionSet):
            try:
                validate_assertions(get(name), bindings.get(name, item.platform), item)
            except ValueError as error:
                raise ObligationDerivationError(str(error)) from error
        groups.setdefault(name, []).append(item)
    return [row for name, items in groups.items() for row in get(name).omega(items)]
