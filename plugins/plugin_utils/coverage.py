# SPDX-License-Identifier: GPL-3.0-or-later
"""Value-free dispositions fixed before any operational observation."""
from __future__ import annotations

import re

AVAILABILITY_REASONS = frozenset({
    "no_adapter_for_action", "no_admission_for_leaf", "unsupported_state", "no_pack_for_platform",
    "no_reader_for_platform",
    "no_reader_for_cell",
    "no_certified_enumeration",
    "no_reader_for_leaf", "no_reader_for_mode", "mode_required", "wrong_interface_type",
    "no_reader_for_protocol", "uncertified_read", "unparsed_line_argument",
    "host_unresolved", "host_not_declared", "arguments_withheld", "no_subject_in_scope",
    "no_platform_default",
    "vaulted_value",
    # A BGP neighbor that takes its remote AS from a peer group, and an entry that names a
    # peer group instead of a neighbor address. converg verifies neither yet.
    "remote_as_from_peer_group", "peer_group_entry",
    # A BGP neighbor whose remote AS and shutdown setting no task of the run names.
    "remote_as_not_named",
    # A BGP neighbor that a replaced task names with a shutdown setting and no remote AS, and a
    # replaced entry with neither after an earlier task wrote the neighbor or an earlier entry of
    # the same task named its remote AS.
    "remote_as_reset_by_replace",
    # The shutdown leaf of a BGP neighbor that is not activated in the family. The family
    # summary does not list it, so its session state cannot be read there.
    "not_activated_in_family",
    # A BGP address family entry that does not set activate, when no obligation of the run names
    # its neighbor in that cell. converg's claim for such an entry is its activation. It replaces
    # only a verified label; a leaf without an admission keeps its own reason.
    "activation_not_named",
    # A BGP value a later task of the run replaced: a rewrite retired the neighbor (also when a
    # later task writes it again), or a later task wrote or reset the same leaf. The final state is
    # claimed from the later task. It replaces only a verified label.
    "superseded_by_later_task",
    # A value that another entry of the same task wrote over, reset or retired. The task's
    # later entry holds the final value; the earlier entry's leaf claims nothing.
    "superseded_in_same_task",
    # A BGP value a later entry of the same task replaced: two entries name one neighbor, and the
    # later one writes or resets the same leaf. The final state is claimed from the later entry.
    "superseded_by_later_entry",
    # An IOS BGP neighbor entry whose shutdown names graceful, unless shutdown.set is false. The
    # module sends a graceful shutdown, and the session may stay up past the deadline. converg does
    # not verify it yet. converg keeps its record of the graceful shutdown until a later graceful
    # entry, a retire, or a later plain shutdown in a task whose every neighbor entry writes
    # shutdown.set true clears it; otherwise it cannot rule out that the line survived. While the
    # record stands it also names the shutdown leaf of another entry for the same neighbor, and
    # every leaf of such an entry that keeps no claim once the session claim is withheld.
    "graceful_shutdown",
    "written_leaf_and_alias_checks_skipped_non_mapping",
    "written_leaf_and_alias_checks_skipped_template",
})
DISPOSITIONS = frozenset({"verified", "irrelevant", "unclaimed", "blocking"})
_FIELDS = {"sequence", "device", "action", "path", "disposition", "reason"}
_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*")
_PATH = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:\[[0-9]*\])?(?:\.[A-Za-z_][A-Za-z0-9_]*(?:\[[0-9]*\])?)*")


def spellable_action(value: object) -> bool:
    return isinstance(value, str) and _NAME.fullmatch(value) is not None


def spellable_path(value: object) -> bool:
    return isinstance(value, str) and _PATH.fullmatch(value) is not None


def devices(records: list[dict]) -> set[str]:
    return {item["device"] for item in records if item["device"]}


def validate(records: object) -> None:
    """Reject free-form evidence, outcome reasons, and ambiguous dispositions."""
    if not isinstance(records, list):
        raise TypeError("coverage must be a list")
    for item in records:
        if (not isinstance(item, dict) or set(item) != _FIELDS
                or type(item["sequence"]) is not int or item["sequence"] < 0
                or not isinstance(item["device"], str)
                or (item["action"] is not None and not spellable_action(item["action"]))
                or (item["action"] is None and item["path"] is not None)
                or (item["path"] is not None and
                    not spellable_path(item["path"]))
                or item["disposition"] not in DISPOSITIONS):
            raise ValueError("invalid value-free coverage record")
        if item["disposition"] == "unclaimed":
            if item["reason"] not in AVAILABILITY_REASONS:
                raise ValueError("unclaimed reason must describe evidence availability")
        elif item["reason"] is not None:
            raise ValueError("only unclaimed coverage can carry an availability reason")


def unclaimed(records: list[dict]) -> list[dict]:
    return [dict(item) for item in records if item["disposition"] == "unclaimed"]


def validate_decision(decision, obligations, sealed: list[dict]) -> None:
    """An evaluator cannot shrink the plan or move a refutation into coverage."""
    if ([item.obligation_id for item in decision.findings]
            != [item.obligation_id for item in obligations]
            or decision.coverage != sealed
            or decision.scope["unclaimed"] != unclaimed(sealed)):
        raise ValueError("decision changed the sealed verification scope")
