# SPDX-License-Identifier: GPL-3.0-or-later
"""Controller read brackets. Device time is unknown unless read from the device."""
from __future__ import annotations

import math
from collections.abc import Mapping
from datetime import UTC, datetime


def utc_now() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def finite_nonnegative(value: object) -> bool:
    return (
        not isinstance(value, bool) and isinstance(value, (int, float))
        and math.isfinite(value) and value >= 0
    )


def valid_read_timing(value: object) -> bool:
    if not isinstance(value, Mapping) or set(value) != {
        "read_started_at", "read_ended_at", "read_started_monotonic",
        "read_ended_monotonic", "device_time",
    }:
        return False
    for key in ("read_started_at", "read_ended_at"):
        text = value[key]
        if not isinstance(text, str) or not text.endswith("Z"):
            return False
        try:
            datetime.fromisoformat(text)
        except ValueError:
            return False
    start, end = value["read_started_monotonic"], value["read_ended_monotonic"]
    return (
        finite_nonnegative(start) and finite_nonnegative(end) and start <= end
        and (value["device_time"] is None or finite_nonnegative(value["device_time"]))
    )
