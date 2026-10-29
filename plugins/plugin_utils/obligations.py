# SPDX-License-Identifier: GPL-3.0-or-later
"""Derive obligation groups through the intent category catalogue."""


class ObligationIdCollision(Exception):
    """Different obligations produced the same stable identifier."""


class ObligationDerivationError(Exception):
    """Intent is incomplete or contradictory and cannot become obligations."""


class ClaimKindError(ObligationDerivationError):
    """A derived obligation disagrees with its category's claim kind declarations."""


class UndeclaredClaimKind(ClaimKindError):
    """A category derived an obligation of a kind it does not declare."""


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
            raise ObligationDerivationError(f"intent (type {type(item).__name__}) has no category") from error
        if not isinstance(name, str) or not name:
            raise ObligationDerivationError(f"intent (type {type(item).__name__}) has no category")
        if isinstance(item, AssertionSet):
            try:
                validate_assertions(get(name), bindings.get(name, item.platform), item)
            except ValueError as error:
                raise ObligationDerivationError(str(error)) from error
        groups.setdefault(name, []).append(item)
    derived = []
    for name, items in groups.items():
        category = get(name)
        for item in category.omega(items):
            if item.kind not in {kind.name for kind in category.kinds}:
                raise UndeclaredClaimKind(
                    f"category {name} derived obligation kind {item.kind!r}, which it does not declare")
            try:
                category.kind(item.kind).check_rows(item.rows)
            except ValueError as error:
                raise ClaimKindError(str(error)) from error
            derived.append(item)
    return derived
