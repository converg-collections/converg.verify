# SPDX-License-Identifier: GPL-3.0-or-later
"""Parameterized scalar, range, text and reviewed-codec contracts."""
# Canonical domains keep booleans distinct from integers.
# pylint: disable=unidiomatic-typecheck
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from types import MappingProxyType

from .base import DIGEST, NEVER, Display, ValueRefused, ValueType, text_digest, unmasked


@dataclass(frozen=True)
class IntRange(ValueType):
    lo: int
    hi: int

    def __post_init__(self):
        super().__post_init__()
        if type(self.lo) is not int or type(self.hi) is not int or self.lo > self.hi:
            raise ValueError("invalid_range")

    def _normalize(self, value, **kwargs):
        if isinstance(value, str) and re.fullmatch(r"-?[0-9]+", value):
            value = int(value)
        if type(value) is not int or not self.lo <= value <= self.hi:
            raise ValueRefused("invalid_value")
        return value


@dataclass(frozen=True)
class Enum(ValueType):
    values: tuple

    def __post_init__(self):
        super().__post_init__()
        values = tuple(self.values)
        if not values or any(type(v) not in (str, int, bool) for v in values):
            raise ValueError("invalid_enum")
        if len({(type(v), v) for v in values}) != len(values):
            raise ValueError("invalid_enum")
        object.__setattr__(self, "values", values)

    def _normalize(self, value, **kwargs):
        if not any(type(value) is type(v) and value == v for v in self.values):
            raise ValueRefused("invalid_value")
        return value


@dataclass(frozen=True)
class Pattern(ValueType):
    regex: str
    examples: tuple

    def __post_init__(self):
        super().__post_init__()
        try:
            pattern = re.compile(self.regex)
            examples = tuple(self.examples)
            if not examples or not all(isinstance(v, str) and pattern.fullmatch(v) for v in examples):
                raise ValueError
        except (ValueError, TypeError, re.error):
            raise ValueError("invalid_pattern") from None
        object.__setattr__(self, "examples", examples)

    def _normalize(self, value, **kwargs):
        if not isinstance(value, str) or re.fullmatch(self.regex, value) is None:
            raise ValueRefused("invalid_value")
        return value


@dataclass(frozen=True)
class RangeForm:
    separator: str = ","
    interval: str = "-"

    def __post_init__(self):
        if (not self.separator or not self.interval or self.separator == self.interval
                or any(char.isalnum() for char in self.separator + self.interval)):
            raise ValueError("invalid_range_form")


@dataclass(frozen=True)
class RangeList(ValueType):
    lo: int
    hi: int
    forms: Mapping = field(default_factory=dict)

    def __post_init__(self):
        super().__post_init__()
        IntRange(self.lo, self.hi)
        if not all(isinstance(k, str) and isinstance(v, RangeForm) for k, v in self.forms.items()):
            raise ValueError("invalid_range_form")
        object.__setattr__(self, "forms", MappingProxyType(dict(self.forms)))

    def _normalize(self, value, *, platform=None, **kwargs):
        integer = IntRange(self.lo, self.hi)
        if isinstance(value, str):
            form = self.forms.get(platform, RangeForm())
            members = []
            for item in value.split(form.separator):
                ends = item.strip().split(form.interval)
                if len(ends) == 1:
                    members.append(integer.normalize(ends[0]))
                elif len(ends) == 2:
                    lo, hi = (integer.normalize(v) for v in ends)
                    if lo > hi or hi - lo > 65535:
                        raise ValueRefused("invalid_value")
                    members.extend(range(lo, hi + 1))
                else:
                    raise ValueRefused("invalid_value")
            value = members
        if not isinstance(value, (list, tuple)) or len(value) > 65536:
            raise ValueRefused("invalid_value")
        return tuple(sorted({integer.normalize(v) for v in value}))


@dataclass(frozen=True)
class Text(ValueType):
    max_len: int

    def __post_init__(self):
        if not isinstance(self.display, Display):
            raise TypeError("invalid_display")
        if type(self.max_len) is not int or self.max_len < 0:
            raise ValueError("invalid_text_limit")

    def _normalize(self, value, **kwargs):
        if not isinstance(value, str) or len(value) > self.max_len or (value and not value.isprintable()):
            raise ValueRefused("invalid_value")
        return text_digest(value) if self.display is DIGEST else value

    def check(self, value, **kwargs):
        if self.display is DIGEST:
            return Digest().check(value)
        return super().check(value, **kwargs)


@dataclass(frozen=True)
class Digest(ValueType):
    display: Display = field(default=DIGEST, kw_only=True)

    def __post_init__(self):
        if self.display is not DIGEST:
            raise ValueError("invalid_digest_display")

    def _normalize(self, value, **kwargs):
        if not isinstance(value, str):
            raise ValueRefused("invalid_value")
        return text_digest(value)

    def check(self, value, **kwargs):
        return isinstance(value, str) and re.fullmatch(r"sha256:[0-9a-f]{16}(?::[0-9a-f]{16}){3}", value) is not None


@dataclass(frozen=True)
class Secret(ValueType):
    display: Display = field(default=NEVER, kw_only=True)

    def __post_init__(self):
        if self.display is not NEVER:
            raise ValueError("secret_display")

    def _normalize(self, value, **kwargs):
        raise ValueRefused("secret_leaf")


@dataclass(frozen=True)
class HookRef:
    name: str

    def __post_init__(self):
        if not isinstance(self.name, str) or not self.name or any(not p.isidentifier() for p in self.name.split(".")):
            raise ValueError("invalid_hook_ref")

    def resolve(self, hooks):
        hook = (hooks or {}).get(self.name)
        if not callable(hook):
            raise ValueRefused("codec_unavailable")
        return hook


@dataclass(frozen=True)
class Codec(ValueType):
    hook: HookRef
    check_hook: object

    def __init__(self, hook, check, *, display=None):
        from .base import SHOWN

        object.__setattr__(self, "hook", hook)
        object.__setattr__(self, "check_hook", check)
        object.__setattr__(self, "display", SHOWN if display is None else display)
        self.__post_init__()
        if not isinstance(hook, HookRef) or not (isinstance(check, HookRef) or callable(check)):
            raise TypeError("invalid_codec")

    def _valid(self, value, hooks):
        check = self.check_hook.resolve(hooks) if isinstance(self.check_hook, HookRef) else self.check_hook
        try:
            return check(value) is True
        except Exception:  # noqa: BLE001 - hook exceptions must not expose input values.
            raise ValueRefused("invalid_value") from None

    def _normalize(self, value, *, hooks=None, **kwargs):
        hook = self.hook.resolve(hooks)
        try:
            result = hook(value)
        except Exception:  # noqa: BLE001 - hook exceptions must not expose input values.
            raise ValueRefused("invalid_value") from None
        unmasked(result)
        if not self._valid(result, hooks):
            raise ValueRefused("invalid_value")
        return result

    def check(self, value, *, hooks=None):
        try:
            unmasked(value)
            return self._valid(value, hooks)
        except ValueRefused:
            return False
