# SPDX-License-Identifier: GPL-3.0-or-later
"""Derive obligation groups through the intent category catalogue."""

import json
import re
from collections.abc import Mapping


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


def sealed(intents, required_samples):
    """Return the obligations seal stores for these intents, before it adds their reads.

    Each temporal claim takes the sampling policy's sample count, and every other claim takes
    none. Seal and both decision boundaries derive through this one function.
    """
    from dataclasses import replace

    from ansible_collections.converg.verify.plugins.plugin_utils.categories import get

    return [replace(item, required_samples=required_samples if item.kind in get(item.category).temporal_kinds
                    else None) for item in derive(intents)]


_OBLIGATION_ID = re.compile(r"[0-9a-f]{16}")


def _name(identity, fallback):
    """Name an obligation by its id only when the id is a safe one."""
    return f"obligation {identity}" if _OBLIGATION_ID.fullmatch(identity) else fallback


def _comparable(item):
    """The canonical JSON text of an obligation without its reads.

    Text, not data, is compared, so a value that only Python counts as equal, such as 1.0 for 1
    or true for 1, is still a change.
    """
    return json.dumps({key: value for key, value in item.items() if key != "reads"}, sort_keys=True)


def sealed_differences(stored, intents, required_samples) -> list[str]:
    """Name each way the stored obligations differ from the ones the stored intents derive.

    Every field except ``reads`` is compared, as canonical JSON text. The reads are checked by
    the platform proof contract and by the decoders.
    Each message names the obligation and says whether it is missing, extra or changed. It
    never names a value.
    """
    from ansible_collections.converg.verify.plugins.plugin_utils.categories import get
    from ansible_collections.converg.verify.plugins.plugin_utils.contract import AssertionSet

    if not isinstance(stored, list) or not isinstance(intents, list):
        return ["the sealed plan has no obligations or intents list to compare"]
    try:
        rebuilt = sealed([AssertionSet.from_dict(item, get(item["category"])) for item in intents], required_samples)
    except (ObligationDerivationError, ObligationIdCollision):
        # Seal records this derivation problem and stores no obligations.
        rebuilt = []
    except (TypeError, ValueError, KeyError, AttributeError):
        return ["the sealed intents cannot be read back to derive their obligations"]
    return differences(stored, rebuilt)


def differences(stored, rebuilt) -> list[str]:
    """Name each way the stored obligations differ from the rebuilt ones that `sealed` gives.

    This is the one rule for what a sealed obligation is: every field except ``reads``, as
    canonical JSON text. The plan check of a traced category uses it on the obligations of
    its replayed intents, and `sealed_differences` on those of the stored intents.
    """
    if not isinstance(stored, list):
        return ["the sealed plan has no obligations list to compare"]
    expected = {item.obligation_id: _comparable(item.to_dict()) for item in rebuilt}
    differences = []
    seen = set()
    for index, item in enumerate(stored):
        identity = item.get("obligation_id") if isinstance(item, Mapping) else None
        if not isinstance(identity, str):
            differences.append(f"sealed obligation {index} is extra: it has no obligation id")
            continue
        name = _name(identity, f"sealed obligation {index}")
        if identity in seen:
            differences.append(f"{name} is extra: it occurs more than once")
            continue
        seen.add(identity)
        if identity not in expected:
            differences.append(f"{name} is extra: the sealed intents do not derive it")
            continue
        try:
            same = _comparable(item) == expected[identity]
        except (TypeError, ValueError):
            same = False
        if not same:
            differences.append(f"{name} is changed from the one the sealed intents derive")
    differences.extend(f"{_name(identity, 'a derived obligation')} is missing: the sealed intents derive it"
                       for identity in expected if identity not in seen)
    return differences
