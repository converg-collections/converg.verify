# SPDX-License-Identifier: GPL-3.0-or-later
"""Frozen value contracts and value-free refusal results.

normalize admits intake; check tests canonical values; device returns an unreadable
part on refusal. render accepts canonical values and applies the display rule.
Secret values must be selected as Secret by the intake or read schema, before any
normalizer runs. These types do not infer secrecy from arbitrary text.
"""
import hashlib
from collections.abc import Mapping
from dataclasses import dataclass
from enum import Enum


class Display(Enum):
    SHOWN = "shown"
    DIGEST = "digest"
    NEVER = "never"


SHOWN, DIGEST, NEVER = Display.SHOWN, Display.DIGEST, Display.NEVER


class ValueRefused(ValueError):
    """A fixed reason, without the refused value."""


@dataclass(frozen=True)
class UnreadablePart:
    reason: str


def unmasked(value, depth=0):
    """Reject masks even inside values passed to a reviewed codec."""
    if depth > 16:
        raise ValueRefused("invalid_value")
    if isinstance(value, str) and "********" in value:
        raise ValueRefused("masked_value")
    if isinstance(value, Mapping):
        for key, child in value.items():
            unmasked(key, depth + 1)
            unmasked(child, depth + 1)
    elif isinstance(value, (tuple, list, set, frozenset)):
        for child in value:
            unmasked(child, depth + 1)


def text_digest(value):
    digest = hashlib.sha256(value.encode("utf-8")).hexdigest()
    return "sha256:" + ":".join(digest[i:i + 16] for i in range(0, 64, 16))


@dataclass(frozen=True, kw_only=True)
class ValueType:
    display: Display = SHOWN

    def __post_init__(self):
        if not isinstance(self.display, Display):
            raise TypeError("invalid_display")
        if self.display is DIGEST:
            raise ValueError("digest_requires_text")

    def normalize(self, value, *, platform=None, hooks=None):
        unmasked(value)
        try:
            result = self._normalize(value, platform=platform, hooks=hooks)
            unmasked(result)
            return result
        except ValueRefused:
            raise
        except (ValueError, TypeError, OverflowError):
            raise ValueRefused("invalid_value") from None

    def _normalize(self, value, *, platform=None, hooks=None):
        raise NotImplementedError

    def check(self, value, *, hooks=None):
        try:
            normalized = self.normalize(value, hooks=hooks)
            return type(normalized) is type(value) and normalized == value
        except ValueRefused:
            return False

    def device(self, value, platform, *, hooks=None):
        try:
            return self.normalize(value, platform=platform, hooks=hooks)
        except ValueRefused as error:
            reason = str(error) if str(error) in {"masked_value", "secret_leaf"} else "unknown_word"
            return UnreadablePart(reason)

    def render(self, value, *, hooks=None):
        if self.display is NEVER:
            return None
        if not self.check(value, hooks=hooks):
            raise ValueRefused("invalid_value")
        return str(value)
