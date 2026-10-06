# SPDX-License-Identifier: GPL-3.0-or-later
"""Device duration grammar and device epoch values for same-device anchoring."""
from __future__ import annotations

import re

from ansible_collections.converg.verify.plugins.plugin_utils.timing import finite_nonnegative

# Allowance on the bracketing of device durations, not device-to-controller offset.
# Epoch ages still require device-local now. Never subtract the controller clock.
CLOCK_SKEW_BOUND_SECONDS = 1.0
# Assumed maximum relative clock drift. This is not a measured certification.
CLOCK_DRIFT_BOUND_PPM = 100


def ios_duration(rendering: str) -> tuple[int | None, int | None, bool]:
    seconds, grain, never = None, None, False
    match = re.fullmatch(r"([0-9]{2}):([0-9]{2}):([0-9]{2})", rendering)
    if match:
        hours, minutes, remainder = map(int, match.groups())
        if hours < 24 and minutes < 60 and remainder < 60:
            seconds = hours * 3600 + minutes * 60 + remainder
            grain = 1
    elif rendering == "never":
        never = True
    else:
        for pattern, large, small in (
            (r"([0-9]+)d([0-9]{1,2})h", 86400, 3600),
            (r"([0-9]+)w([0-9])d", 604800, 86400),
            (r"([0-9]+)y([0-9]{1,2})w", 31536000, 604800),
        ):
            coarse = re.fullmatch(pattern, rendering)
            if coarse:
                major, minor = map(int, coarse.groups())
                if major > 0 and minor * small < large:
                    seconds, grain = major * large + minor * small, small
                break
    return seconds, grain, never


def eos_age(epoch: object, state: str) -> dict:
    # Keep the device epoch unchanged. Fact decoding anchors it to the shared clock read.
    return {
        "seconds": None,
        "semantics": "established_duration" if state == "Established" else "since_last_established",
        "granularity_seconds": None, "certified": False,
        "basis": "eos_epoch",
        "transition_epoch": epoch if finite_nonnegative(epoch) else None,
    }
