# SPDX-License-Identifier: GPL-3.0-or-later
"""Bound diagnostic text before it enters the spool or normalized evidence."""

import json
import math
import re

MAX_MESSAGE = 512
UNSAFE_MESSAGE = re.compile(
    r"\b(?:password|passwd|secret|credential|private[ _-]?key|"
    r"api[ _-]?key|access[ _-]?token|auth(?:entication)?[ _-]?token|"
    r"snmp-server\s+community|community\s+(?:\d+:\d+|\d+)|"
    r"show\s+running-config|running-config|current configuration|"
    r"router\s+bgp\s+\d+|bgp router identifier|local AS number)\b|"
    r"[A-Za-z0-9+/=]{32,}|"
    r"(?=[A-Za-z0-9+/=_-]{32,}(?![A-Za-z0-9+/=_-]))"
    r"(?=[A-Za-z0-9+/=_-]*\d)[A-Za-z0-9+/=_-]{32,}|"
    r"(?:^|\s)(?:\d{1,3}\.){3}\d{1,3}\s+\d+\s+\d+",
    re.IGNORECASE,
)


def sanitize_message(value: object) -> str:
    """Keep a short context prefix and discard potentially sensitive suffixes."""
    text = " ".join(str(value).split())
    unsafe = UNSAFE_MESSAGE.search(text)
    if unsafe is not None:
        text = text[:unsafe.start()] + "[redacted]"
    text = text.replace("{", "[").replace("}", "]")
    return text[:MAX_MESSAGE] or "[empty diagnostic]"


def counted(count: int, noun: str) -> str:
    """Use the same singular rule in every surfaced count."""
    return f"{count} {noun}{'s' if count != 1 else ''}"


def observed_value(value: object) -> str:
    """Render only bounded scalar evidence, withholding unsafe values entirely."""
    items = value if isinstance(value, (list, tuple)) else (value,)
    if len(items) > 16:
        return "not shown"
    for item in items:
        if item is not None and type(item) not in (str, bool, int, float):
            return "not shown"
        if isinstance(item, int) and item.bit_length() > 266:
            return "not shown"
        if isinstance(item, float) and not math.isfinite(item):
            return "not shown"
        if isinstance(item, str) and (
                (item and sanitize_message(item) != item)
                or re.fullmatch(r"(?:0[0-9]|1[0-5])(?:[0-9a-fA-F]{2}){2,}", item)):
            return "not shown"
    rendered = json.dumps(list(value) if isinstance(value, (list, tuple)) else value, ensure_ascii=True)
    if len(rendered) > 80 or sanitize_message(rendered) != rendered:
        return "not shown"
    return rendered
