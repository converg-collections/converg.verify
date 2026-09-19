# SPDX-License-Identifier: GPL-3.0-or-later
"""State-conditioned session age, under the documented timer assumptions."""
from __future__ import annotations

import re
from collections.abc import Mapping

from ansible_collections.converg.verify.plugins.plugin_utils.timing import finite_nonnegative

# S-clock assumption in seconds. This is a deployment bound, not a measured skew.
# Epoch ages still require device-local now. Never subtract the controller clock.
CLOCK_SKEW_BOUND_SECONDS = 1.0


def ios_age(rendering: str, state: str) -> dict:
    semantics = "established_duration" if state == "Established" else "since_last_established"
    seconds, grain, certified = None, None, False
    match = re.fullmatch(r"([0-9]{2}):([0-9]{2}):([0-9]{2})", rendering)
    if match:
        hours, minutes, remainder = map(int, match.groups())
        if hours < 24 and minutes < 60 and remainder < 60:
            seconds = hours * 3600 + minutes * 60 + remainder
            grain = 1
            # Only the Established hh:mm:ss format has a committed age fixture.
            certified = state == "Established"
    elif rendering == "never":
        semantics = "never_established"
    else:
        # Unit arithmetic only. No device fixtures certify these renderings,
        # truncation, boundaries, or timer behavior. They cannot license a pass.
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
    return {
        "seconds": seconds, "semantics": semantics, "granularity_seconds": grain,
        "certified": certified, "basis": "ios_duration", "transition_epoch": None,
    }


def eos_age(epoch: object, state: str) -> dict:
    # The installed collection and committed summary have no certified device now.
    return {
        "seconds": None,
        "semantics": "established_duration" if state == "Established" else "since_last_established",
        "granularity_seconds": None, "certified": False,
        "basis": "eos_epoch_without_clock",
        "transition_epoch": epoch if finite_nonnegative(epoch) else None,
    }


def licensed_seconds(neighbor: Mapping, skew_bound: float) -> float | None:
    """Return an Established interval length, never an unconditioned duration."""
    if neighbor.get("state") != "Established":
        return None
    age = neighbor.get("age")
    if not isinstance(age, Mapping) or age.get("certified") is not True:
        return None
    if age.get("semantics") != "established_duration":
        return None
    # This is the sole currently certified format and clock basis.
    if (age.get("basis") != "ios_duration" or type(age.get("granularity_seconds")) is not int
            or age["granularity_seconds"] != 1):
        return None
    seconds = age.get("seconds")
    if not finite_nonnegative(seconds) or not 0 <= seconds < 86400:
        return None
    if not finite_nonnegative(skew_bound) or skew_bound < CLOCK_SKEW_BOUND_SECONDS:
        return None
    return seconds - age["granularity_seconds"] - 2 * skew_bound
