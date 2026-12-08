# SPDX-License-Identifier: GPL-3.0-or-later
"""Link each verified written leaf to the obligation rows that prove it.

The adapter declares what each written leaf means and where it came from. The engine
records what composition did to each contribution. The category declares which rows
prove a contribution. This module checks the whole relation and resolves each leaf.

A coverage row of a migrated action says `verified` only when every contribution the
leaf feeds is still live after composition and an actual final row proves it by a
declared recipe. A lost contribution makes the leaf unclaimed with the real cause. A
missing link is an integrity failure, never a quiet unclaimed label.

Everything here is deterministic: IDs are hashes of canonical JSON, lists are sorted,
and nothing reads a clock.
"""
from __future__ import annotations

import hashlib
import importlib
import json
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

from ansible_collections.converg.verify.plugins.plugin_utils import contract as c
from ansible_collections.converg.verify.plugins.plugin_utils import coverage

# The plan and artifact proof section. A section of another version is refused, never
# read as if it passed. Version 2 adds the retained source and records defaults at reset.
PROOF_VERSION = "converg.proof.v2"
# The capture metadata a migrated adapter writes. Its meaning did not change with the
# section, so records captured under it stay valid.
CAPTURE_PROOF_VERSION = "converg.proof.v1"
# The parts of a captured record that compilation of a traced writer reads.
SOURCE_TASK_FIELDS = {"action": "", "host": "", "inventory_host": "", "fields": {}, "args_available": True,
                      "check_mode": False, "failed": False, "skipped": False, "unreachable": False}

LIVE, COALESCED = "live", "coalesced"
SUPERSEDED, RESET, RETIRED = "superseded", "reset", "retired"
OUTCOMES = frozenset({LIVE, COALESCED, SUPERSEDED, RESET, RETIRED})
DEAD = frozenset({SUPERSEDED, RESET, RETIRED})

LATER_TASK = "superseded_by_later_task"
SAME_TASK = "superseded_in_same_task"

# A declared no-claim rule fixes its reason. An adapter cannot excuse a leaf with prose:
# each rule holds only where the adapter's predicate for it holds.
NO_CLAIM_RULES = {
    "cluster_gap": "no_admission_for_leaf",
    "bgp_group_entry": "peer_group_entry",
    "bgp_group_member": "remote_as_from_peer_group",
    "bgp_unadmitted_option": "no_admission_for_leaf",
    "family_unused_option": "no_admission_for_leaf",
    "family_uncertified_option": "uncertified_read",
    "legacy_interface_mode": "no_reader_for_mode",
    "legacy_unused_option": "no_admission_for_leaf",
    "missing_vrf_target": "no_admission_for_leaf",
    "unadmitted_leaf": "no_admission_for_leaf", "uncertified_form": "uncertified_read",
    "unread_leaf": "no_reader_for_leaf",  # a path outside the claimed fields of an action without a reader for it
    "entry_without_effect": "no_subject_in_scope",  # an entry that writes no value of its own
    "task_without_effect": "no_subject_in_scope",  # a task none of whose entries writes a value
    "selector_without_address": "no_admission_for_leaf",  # a selector written beside no address
    "selector_ignored": "no_admission_for_leaf",  # a selector another written selector overrides
    "unadmitted_address_form": "no_admission_for_leaf",  # an address form converg does not admit
    "acl_unparsed_line": "unparsed_line_argument",
    "acl_unused_field": "no_admission_for_leaf",
    "lag_unread_mode": "no_reader_for_mode",
    "mode_required": "mode_required",
    "wrong_interface_type": "wrong_interface_type",
    "unread_address_form": "no_reader_for_leaf",  # an address form converg has no reader for
}

# Origins of values no written leaf carries.
IMPLICIT_RULES = frozenset({
    "vrf_definition_form",  # vrf_global always writes the `vrf definition` form.
    "replaced_resets_unnamed",  # replaced clears a value the entry does not name.
    "replaced_assigns_set",  # replaced makes a configured set exactly the named members.
    "listed_default_membership",  # IOS still checks the listed member when removal of unlisted members has no reader.
    "family_target_comparison",  # The route-target write selects contains or exact comparison.
    "platform_default",  # a platform default fills a value replaced reset.
})

# `entry` stands for every value its own entry wrote or implied, as `state` does for its task.
ROLES = frozenset({"identity", "value", "entry", "state", "sources", "entry_state"})
# Classification adds one unclaimed task row when it could not check the written leaves.
SKIPPED_CHECKS = frozenset({"non_mapping", "template"})
FORMS = frozenset({"equals", "member", "exact", "comparison", "typed"})
VOIDING_PROBLEMS = frozenset({"INTEGRITY_FAILED", "INTENT_CONFLICT", "NO_VERIFIABLE_INTENT"})

# Per-category recipe tables live with the category that derives the rows.
_RECIPE_MODULES = {
    "advertisement": "ansible_collections.converg.verify.plugins.plugin_utils.categories.advertisement",
    "acl": "ansible_collections.converg.verify.plugins.plugin_utils.categories.acl",
    "ospf": "ansible_collections.converg.verify.plugins.plugin_utils.categories.ospf",
    "acl_attachment": "ansible_collections.converg.verify.plugins.plugin_utils.categories.acl_attachment",
    "lag": "ansible_collections.converg.verify.plugins.plugin_utils.categories.lag",
    "bgp": "ansible_collections.converg.verify.plugins.plugin_utils.categories.bgp",
    "vrf": "ansible_collections.converg.verify.plugins.plugin_utils.categories.vrf",
    "vrf_af": "ansible_collections.converg.verify.plugins.plugin_utils.categories.vrf",
    "vrf_interface": "ansible_collections.converg.verify.plugins.plugin_utils.categories.vrf",
}
# Declared withholding rules by category: rule(contribution, expression) returns a closed
# reason when the composed intent withholds proof, or None. None exist yet.
WITHHOLDING: dict[str, tuple] = {}


def is_migrated(action) -> bool:
    """Whether an action's coverage uses this rule. Every other action keeps its current path.

    The adapter of the action declares it. The bindings collect those declarations, so no
    action or platform name is written here.
    """
    from ansible_collections.converg.verify.plugins.plugin_utils import bindings

    return action in bindings.PROOF_ACTIONS


class ProofError(ValueError):
    """The proof section or its metadata is malformed."""


class ProofMissing(ProofError):
    """A stored plan publishes verified rows of a migrated action and has no proof section."""


class VoidedRow(ProofError):
    """A stored plan with a voiding problem publishes a verified row."""


# The one refusal of a plan sealed before the proof contract existed.
PREDATES_CONTRACT = (f"sealed plan integrity failed: the plan predates the {PROOF_VERSION} proof contract; "
                     "capture the run again with this converg version")


def canonical(value: Any) -> Any:
    """A JSON-native copy with sets sorted and tuples as lists."""
    if value is None or type(value) in (str, int, bool, float):
        return value
    if isinstance(value, Mapping):
        return {str(key): canonical(child) for key, child in value.items()}
    if isinstance(value, (set, frozenset)):
        items = [canonical(child) for child in value]
        return sorted(items, key=_text)
    if isinstance(value, (list, tuple)):
        return [canonical(child) for child in value]
    if isinstance(value, c.Polarity):
        return value.value
    return value


def _text(value: Any) -> str:
    return json.dumps(canonical(value), sort_keys=True, separators=(",", ":"))


def same(left: Any, right: Any) -> bool:
    """Whether two values have the same canonical JSON text.

    Python equality reads true, 1 and 1.0 as equal. The digest and the proof evaluator do
    not, so a stored result is compared with its derivation in this form.
    """
    return _text(left) == _text(right)


def digest(value: Any, length: int = 16) -> str:
    return hashlib.sha256(_text(value).encode("utf-8")).hexdigest()[:length]


@dataclass(frozen=True)
class Recipe:
    """One declared way an actual row proves a contribution.

    `equals`: the row's inner expectation is `Equals(value)` for a scalar or presence.
    `member`: the row compares the set with `OrderedSubsequence` (contains) or
    `OrderedEquals` (exact), and the member is among its items.
    `exact`: the row compares the set with `OrderedEquals` and its items are exactly the
    contribution's value. Contains never proves exactness. Under a recipe whose polarity is
    `default`, the whole default value of a set is such a value.
    `guard` names the row guard the category wraps around the comparison.
    """

    recipe_id: str
    category: str
    kinds: frozenset[str]
    attribute: str
    form: str
    guard: str | None = None
    polarity: str = "asserted"
    temporal: str = "point"
    ceiling: str = "point"
    value_none: bool | None = None
    row_field: str | None = None
    exact_kind: bool = False
    exact_flag: str | None = None
    row_check: Callable | None = None
    row_polarity: c.Polarity = c.Polarity.ASSERTED

    def __post_init__(self) -> None:
        object.__setattr__(self, "kinds", frozenset(self.kinds))
        if self.form not in FORMS:
            raise ValueError(f"recipe {self.recipe_id} has an unknown form")


GUARDS = {
    "being_deleted": (c.FieldIn("being_deleted", frozenset({True})), c.OneOf(frozenset())),
}


def recipes(category: str) -> tuple[Recipe, ...]:
    """Every recipe of the module that holds this category's recipes; `matches` checks each one's category."""
    name = _RECIPE_MODULES.get(category)
    if name is None:
        return ()
    return tuple(getattr(importlib.import_module(name), "PROOF_RECIPES", ()))


def recipe_versions(categories: set[str]) -> dict[str, str]:
    """The recipe version of each category; a module can version each of its categories apart."""
    found = {}
    for name in sorted(categories):
        module = _RECIPE_MODULES.get(name)
        if module is not None:
            loaded = importlib.import_module(module)
            versions = getattr(loaded, "PROOF_RECIPE_VERSIONS", None)
            found[name] = versions[name] if versions is not None else loaded.PROOF_RECIPE_VERSION
    return found


def components(kind: c.Kind, assertion: c.Assertion, replacing: bool) -> list[tuple[Any, Any]]:
    """Split one expressed value into the parts the merge rules treat separately."""
    value = assertion.value
    if assertion.polarity is c.Polarity.ABSENT and kind is c.Kind.SEQUENCE:
        return [({"member": canonical(item)}, canonical(item)) for item in value]
    if kind is c.Kind.SET:
        found = [({"member": item}, item) for item in canonical(frozenset(value))]
    elif kind is c.Kind.MAP:
        found = [({"slot": key}, canonical(value[key])) for key in sorted(value)]
    elif kind is c.Kind.SEQUENCE:
        found = [({"position": index}, canonical(item)) for index, item in enumerate(value)]
    else:
        return [(None, canonical(value))]
    if replacing:
        found.append(({"exact": True}, canonical(frozenset(value) if kind is c.Kind.SET else value)))
    return found


def _key(component: Any) -> str:
    return _text(component)


class CompositionTrace:
    """Record the fate of each contribution where the engine's merge rules act.

    The engine calls `ended`, `wrote`, `reset` and `default` at the points where it
    retires, writes, resets or fills a value. The trace never decides a merged value; it
    only follows the operation the engine names.
    """

    def __init__(self) -> None:
        self.expressions: dict[str, dict] = {}
        self.contributions: dict[str, dict] = {}
        self.problems: list[str] = []
        self._ids: dict[tuple[str, int], str] = {}
        self._mine: dict[str, dict[str, list[str]]] = {}
        self._live: dict[tuple, dict[str, list[str]]] = {}
        self._fates: dict[str, tuple[str, str]] = {}
        self._written: set[str] = set()
        self._generation: dict[tuple, int] = {}

    def expression(self, category, index: int, *, sequence: int, action: str, ordinal: int,
                   entry: str | None, item: c.AssertionSet) -> str:
        """Register one expression before composition, with the entry it came from.

        `entry` is the original entry path for a migrated action and None for any other.
        """
        identity = f"e{sequence}.{ordinal}"
        if identity in self.expressions:
            raise ProofError(f"expression {identity} is registered twice")
        record = {"id": identity, "sequence": sequence, "action": action, "ordinal": ordinal,
                  "entry": entry, "index": index, **canonical(item.to_dict()),
                  "types": {a.attribute: _type_name(a.value) for a in item.assertions}}
        record.setdefault("state", "merged")
        self.expressions[identity] = record
        self._ids[category.name, index] = identity
        replacing = c.STATE_SEMANTICS[item.state].unnamed_attributes is c.Polarity.DEFAULT
        mine: dict[str, list[str]] = {}
        for assertion in item.assertions:
            kind = category.attribute(assertion.attribute).kind
            for component, value in components(kind, assertion, replacing):
                cid = digest([identity, assertion.attribute, component])
                self.contributions[cid] = {
                    "id": cid, "expression": identity, "attribute": assertion.attribute,
                    "component": component, "value": value, "polarity": assertion.polarity.value,
                    "generation": 0, "origins": [], "rule": None}
                mine.setdefault(assertion.attribute, []).append(cid)
        self._mine[identity] = mine
        return identity

    def _end(self, cid: str, outcome: str, cause: str) -> None:
        self._fates.setdefault(cid, (outcome, cause))

    def _slot(self, category: str, subject, attribute: str, polarity: str) -> dict[str, list[str]]:
        return self._live.setdefault((category, subject, attribute, polarity), {})

    def ended(self, category: str, index: int, subject, outcome: str) -> None:
        """A rewrite, a deletion or a recreation ended every earlier value of the subject."""
        cause = self._ids[category, index]
        for key in [key for key in self._live if key[0] == category and key[1] == subject]:
            for cids in self._live.pop(key).values():
                for cid in cids:
                    self._end(cid, outcome, cause)
        self._generation[category, subject] = self._generation.get((category, subject), 0) + 1

    def reset(self, category: str, index: int, subject, attribute: str) -> None:
        cause = self._ids[category, index]
        for key in [key for key in self._live if key[:3] == (category, subject, attribute)]:
            for cids in self._live.pop(key).values():
                for cid in cids:
                    self._end(cid, RESET, cause)

    def wrote(self, category: str, index: int, subject, attribute: str, kind: c.Kind, operation: str,
              expressed: c.Assertion, merged: c.Assertion) -> None:
        """Follow one write the engine applied, by the operation it names."""
        identity = self._ids[category, index]
        mine = self._mine[identity].get(attribute, [])
        generation = self._generation.get((category, subject), 0)
        for cid in mine:
            self.contributions[cid]["generation"] = generation
            self._written.add(cid)
        polarity = expressed.polarity.value
        slot = self._slot(category, subject, attribute, polarity)
        values = {cid: self.contributions[cid]["value"] for cid in self.contributions}

        def end_key(key):
            for cid in slot.pop(key, []):
                self._end(cid, SUPERSEDED, identity)

        def end_exact():
            end_key(_key({"exact": True}))

        def add(key, cid):
            current = slot.get(key)
            if current and _text(values[current[0]]) != _text(values[cid]):
                end_key(key)
            slot.setdefault(key, []).append(cid)

        own = {_key(self.contributions[cid]["component"]): cid for cid in mine}
        if operation == "assign":
            for other in [p for p in ("asserted", "absent", "default") if p != polarity]:
                for cids in self._live.pop((category, subject, attribute, other), {}).values():
                    for cid in cids:
                        self._end(cid, SUPERSEDED, identity)
            for key in list(slot):
                if key not in own or _text(values[slot[key][0]]) != _text(values[own[key]]):
                    end_key(key)
            for key, cid in own.items():
                add(key, cid)
        elif operation in ("union", "absent_union"):
            added = [key for key in own if key not in slot]
            if added:
                end_exact()
            for key, cid in own.items():
                add(key, cid)
        elif operation == "slot_merge":
            changed = [key for key, cid in own.items()
                       if key not in slot or _text(values[slot[key][0]]) != _text(values[cid])]
            if changed:
                end_exact()
            for key, cid in own.items():
                add(key, cid)
        elif operation == "append":
            offset = len(merged.value) - len(expressed.value)
            if expressed.value:
                end_exact()
            for cid in mine:
                position = self.contributions[cid]["component"]["position"]
                add(_key({"position": offset + position}), cid)
        elif operation == "remove":
            removed = {_text(canonical(item)) for item in expressed.value}
            asserted = self._slot(category, subject, attribute, "asserted")
            kept = []
            for key in sorted((key for key in asserted if '"position"' in key),
                              key=lambda key: json.loads(key)["position"]):
                cids = asserted.pop(key)
                if _text(values[cids[0]]) in removed:
                    for cid in cids:
                        self._end(cid, SUPERSEDED, identity)
                else:
                    kept.append(cids)
            if len(kept) != len(merged.value) or any(_text(values[cids[0]]) != _text(canonical(item))
                                                     for cids, item in zip(kept, merged.value)):
                self.problems.append(f"expression {identity} removal does not match the composed sequence")
            exact = asserted.pop(_key({"exact": True}), [])
            for cid in exact:
                self._end(cid, SUPERSEDED, identity)
            for position, cids in enumerate(kept):
                asserted[_key({"position": position})] = cids
            for key, cid in own.items():
                add(key, cid)
        else:
            raise ProofError(f"unknown composition operation {operation!r}")

    def replaced(self, category: str, index: int, subject, reached, defaults: Mapping[str, Any]) -> None:
        """A replacing write reset these attributes and gave some of them a platform default.

        Every live value of a reached attribute ends with outcome reset, an earlier default
        included. Each default is then this writer's own implicit contribution, recorded
        here at the reset, so a later explicit write can supersede it with a cause.
        """
        identity = self._ids[category, index]
        for attribute in reached:
            self.reset(category, index, subject, attribute)
        generation = self._generation.get((category, subject), 0)
        for attribute, value in sorted(defaults.items()):
            cid = digest([identity, attribute, "default"])
            self.contributions[cid] = {
                "id": cid, "expression": identity, "attribute": attribute, "component": None,
                "value": canonical(value), "polarity": "default", "generation": generation,
                "origins": [], "rule": "platform_default"}
            self._written.add(cid)
            self._slot(category, subject, attribute, "default").setdefault(_key(None), []).append(cid)

    def default(self, category: str, subject, attribute: str, value: Any) -> None:
        """Final filling used a default; it must be the one live default a reset recorded.

        Filling adds no contribution of its own.
        """
        cids = self._live.get((category, subject, attribute, "default"), {}).get(_key(None), [])
        if not cids or any(_text(self.contributions[cid]["value"]) != _text(canonical(value)) for cid in cids):
            self.problems.append(f"a default for {category} has no replaced expression that reset it")

    def fates(self) -> dict[str, dict]:
        """The final fate of every registered contribution."""
        result = {}
        keys = {}
        for slot in self._live.values():
            for key, cids in slot.items():
                for cid in cids:
                    keys[cid] = (key, len(cids))
        for cid in sorted(self.contributions):
            if cid in self._fates:
                outcome, cause = self._fates[cid]
                result[cid] = {"contribution": cid, "outcome": outcome, "cause": cause, "key": None}
            elif cid in keys:
                key, count = keys[cid]
                result[cid] = {"contribution": cid, "outcome": COALESCED if count > 1 else LIVE,
                               "cause": None, "key": key}
            else:
                # Registered but never written: an unexplained loss.
                result[cid] = {"contribution": cid, "outcome": None, "cause": None, "key": None}
        return result


def metadata_problem(task) -> str | None:
    """Why a migrated task's stored record cannot be resolved, or None when it can."""
    if not is_migrated(task.action):
        return None
    metadata = task.fields.get("proof") if isinstance(task.fields, Mapping) else None
    shaped = (isinstance(metadata, Mapping) and metadata.get("version") == CAPTURE_PROOF_VERSION
              and isinstance(metadata.get("entries"), (list, tuple))
              and isinstance(metadata.get("leaves"), (list, tuple)))
    if shaped:
        return None
    action = task.action if coverage.spellable_action(task.action) else "its action"
    return (f"task {task.sequence} ({action}) on {task.host} was captured without converg proof "
            f"metadata version {CAPTURE_PROOF_VERSION}. Recapture the run with this converg version.")


def entry_for(fields, sequence: int, ordinal: int, item: c.AssertionSet, problems: list[str]) -> str | None:
    """The original entry path the capture recorded for one produced expression.

    The adapter wrote the entry record at the statement that emitted the entry, so the
    path is read, never inferred from a list position after filtering or sorting.
    """
    metadata = fields.get("proof") if isinstance(fields, Mapping) else None
    entries = metadata.get("entries", ()) if isinstance(metadata, Mapping) else ()
    if ordinal >= len(entries):
        problems.append(f"task {sequence} produced expression {ordinal} with no proof entry")
        return None
    declared = entries[ordinal]
    if (not isinstance(declared, Mapping) or declared.get("category") != item.category
            or declared.get("key") != item.subject.key
            or canonical(declared.get("cell")) != item.subject.cell.to_dict()
            or not isinstance(declared.get("entry"), str)):
        problems.append(f"task {sequence} proof entry {ordinal} does not match its expression")
        return None
    return declared["entry"]


def _type_name(value: Any) -> str:
    return {frozenset: "frozenset", set: "frozenset", tuple: "tuple", dict: "dict"}.get(type(value), "plain")


def _rebuild(record: Mapping) -> c.AssertionSet:
    """The assertion set one stored expression holds, with its value containers."""
    assertions = []
    for item in record["assertions"]:
        kind = record["types"].get(item["attribute"])
        value = item["value"]
        if kind == "frozenset":
            value = frozenset(value)
        elif kind == "tuple":
            value = tuple(value)
        elif kind == "dict" and not isinstance(value, Mapping):
            raise ProofError("a stored map value is not a mapping")
        assertions.append(c.Assertion(item["attribute"], value, c.Polarity(item["polarity"])))
    return c.AssertionSet(record["category"], _subject(record["subject"]), record["platform"],
                          tuple(assertions), tuple(record["sources"]), record.get("state", "merged"),
                          None if record.get("resets") is None else frozenset(record["resets"]),
                          None if record.get("block") is None else tuple(record["block"]))


def replay(section: Mapping) -> tuple[CompositionTrace, list[c.AssertionSet]]:
    """Compose the stored expression ledger again, with the real engine and a fresh trace.

    Returns the trace and the composed intents after platform defaults, so the checks
    can derive what composition did from the ledger alone.
    """
    from ansible_collections.converg.verify.plugins.plugin_utils import bindings, engine
    from ansible_collections.converg.verify.plugins.plugin_utils.categories import get

    trace = CompositionTrace()
    filled = []
    groups: dict[str, list] = {}
    for record in section["expressions"]:
        groups.setdefault(record["category"], []).append(record)
    for name, records in sorted(groups.items()):
        category = get(name)
        by_platform = {binding.platform: binding for binding in bindings.for_category(name)}
        items = []
        # Compose order is numeric run order: task sequence, then entry ordinal. A stored
        # index that disagrees with it is refused; nothing is ordered by its ID string.
        ordered = sorted(records, key=lambda item: (item["sequence"], item["ordinal"]))
        for position, record in enumerate(ordered):
            if (record["index"] != position
                    or type(record["sequence"]) is not int  # pylint: disable=unidiomatic-typecheck
                    or type(record["ordinal"]) is not int):  # pylint: disable=unidiomatic-typecheck
                raise ProofError("the expression ledger is not in run order")
            item = _rebuild(record)
            if canonical(item.to_dict()) != {key: record[key] for key in canonical(item.to_dict())}:
                raise ProofError("a stored expression does not rebuild to itself")
            trace.expression(category, position, sequence=record["sequence"], action=record["action"],
                             ordinal=record["ordinal"], entry=record["entry"], item=item)
            items.append(item)
        try:
            composed = engine.compose(category, items, by_platform, trace=trace)
            if category.conflicts is not None:
                category.conflicts(composed)
            for item in composed:
                filled.append(engine.fill_defaults(category, by_platform[item.platform], item, trace=trace))
        except (ValueError, KeyError) as error:
            raise ProofError("the stored expression ledger does not compose") from error
    return trace, filled


def default_gap_owners(intents, writers: Mapping[int, tuple[str, bool]]):
    """Yield (intent, sequence, attribute) for each reset attribute no platform default fills.

    `writers` maps each task sequence to its action and whether it replaced. A gap belongs
    to the last replaced task that reached the subject and whose module resets the
    attribute. The planner publishes these gaps, and the plan check derives them again
    from the replayed composition with this same rule.
    """
    from ansible_collections.converg.verify.plugins.plugin_utils import adapters, engine
    from ansible_collections.converg.verify.plugins.plugin_utils.categories import get

    def resets(action, name):
        narrow = getattr(adapters.for_action(action), "resets", None)
        return narrow is None or name in narrow

    for item in intents:
        gaps = engine.default_gaps(get(item.category), item)
        if not gaps:
            continue
        sources = [number for number in item.sources if number in writers]
        replaced = [number for number in sources if writers[number][1]]
        for name in gaps:
            owners = [number for number in replaced if resets(writers[number][0], name)] or replaced or sources
            yield item, owners[-1], name


def _derived_gaps(section, intents) -> list[dict]:
    """The default gaps of the migrated tasks, from the replayed composition."""
    writers = {record["sequence"]: (record["action"], record.get("state") == "replaced")
               for record in section["expressions"]}
    migrated = {task["sequence"] for task in section["tasks"]}
    return sorted(({"sequence": sequence, "attribute": name}
                   for _item, sequence, name in default_gap_owners(intents, writers) if sequence in migrated),
                  key=lambda item: (item["sequence"], item["attribute"]))


def _subject(value) -> c.SubjectKey:
    return c.SubjectKey.from_dict(value)


def _feeds(action: str) -> Mapping[str, str]:
    from ansible_collections.converg.verify.plugins.plugin_utils import adapters

    return getattr(adapters.for_action(action), "proof_feeds", None) or {}


def _declared_role(action: str, path: str, entry: str | None) -> str | None:
    """The role the adapter declares for one written path, or None when it declares none.

    The state rule belongs only to a path the adapter names as its state path, and the
    entry rule only to a path it names as standing for its entry. Any other leaf takes its
    role from the declared feed of its path inside its entry. A role stored
    in the plan never chooses the rule that checks the leaf.
    """
    from ansible_collections.converg.verify.plugins.plugin_utils import adapters

    adapter = adapters.for_action(action)
    if path in (getattr(adapter, "proof_state_paths", None) or ()):
        return "state"
    source_role = getattr(adapter, "proof_source_role", None)
    if source_role is not None:
        role = source_role(path)
        if role is not None:
            return role
    if _relative(path, entry) in (getattr(adapter, "proof_entry_paths", None) or ()):
        return "entry"
    feed = _feeds(action).get(_relative(path, entry))
    if feed is None:
        return None
    return "identity" if feed in (getattr(adapter, "proof_identity_feeds", None) or ()) else "value"


def _component_form(component) -> str:
    if component is None:
        return "scalar"
    return next(iter(component))


def record_line(record: Mapping) -> bytes:
    """The bytes of one captured record as the spool stores it on its line."""
    from ansible_collections.converg.verify.plugins.plugin_utils import spool

    return spool.canonical_bytes(record)


def projection(record: Mapping) -> dict:
    """The part of a captured record that compilation of a traced writer reads."""
    from ansible_collections.converg.verify.plugins.plugin_utils import adapters

    values = {name: record.get(name, default) for name, default in SOURCE_TASK_FIELDS.items()}
    select = getattr(adapters.for_action(values["action"]), "proof_source_fields", None)
    if select is not None and isinstance(values["fields"], Mapping):
        values["fields"] = select(values["fields"])
    return canonical(values)


def _source(records, sequences) -> tuple[dict, list[str]]:
    """The capture digest and, for each traced writer, its record and the digest of its line."""
    problems = []
    lines = [record_line(record) for record in records]
    kept = []
    for sequence in sequences:
        found = [record for record in records if isinstance(record, Mapping) and record.get("sequence") == sequence]
        if len(found) != 1:
            problems.append(f"task {sequence} is not one record of the capture")
            continue
        kept.append({"sequence": sequence, "sha256": hashlib.sha256(record_line(found[0])).hexdigest(),
                     "task": projection(found[0])})
    capture = {"record_count": len(records),
               "tasks_sha256": hashlib.sha256(b"".join(item + b"\n" for item in lines)).hexdigest()}
    return {"capture": capture, "records": kept}, problems


def build_section(trace: CompositionTrace, tasks, coverage_rows, gaps, records=None) -> dict:
    """The plan's proof section from the trace and the migrated tasks' capture metadata.

    `records` are the captured records the planner read, in capture order. The section
    keeps each traced writer's record, so reading the plan can compile it again. Without
    records (when the plan check rebuilds a section) the source part is left out.
    """
    from ansible_collections.converg.verify.plugins.plugin_utils import adapters

    migrated = [task for task in tasks if is_migrated(task.action)]
    categories = {record["category"] for record in trace.expressions.values() if is_migrated(record["action"])}
    expressions = {identity: record for identity, record in trace.expressions.items()
                   if record["category"] in categories}
    contributions = {cid: {**record, "origins": []} for cid, record in trace.contributions.items()
                     if record["expression"] in expressions}
    fates = trace.fates()
    problems = list(trace.problems)
    labels = {}
    for row in coverage_rows:
        labels.setdefault((row["sequence"], row["path"]), row)
    leaves, tasks_out = [], []
    by_entry = {}
    for record in expressions.values():
        by_entry[record["sequence"], record["ordinal"]] = record["id"]
    for task in migrated:
        fields = task.to_dict()["fields"]
        metadata = fields["proof"]
        written = set(fields.get("leaf_paths", ()))
        vaulted = set(fields.get("vaulted_paths", ()))
        declared = [leaf.get("path") for leaf in metadata["leaves"] if isinstance(leaf, Mapping)]
        for path in sorted(written - set(declared)):
            problems.append(f"leaf {path} of task {task.sequence} has no declared origin")
        for path in sorted(set(declared) - written):
            problems.append(f"task {task.sequence} declares leaf {path} that it did not write")
        if len(declared) != len(set(declared)):
            problems.append(f"task {task.sequence} declares a leaf twice")
        # The adapter's own consistency checks of its declarations, for example that an
        # address and its selectors bind to one slot.
        adapter = adapters.for_action(task.action)
        check_source = getattr(adapter, "proof_entry_problems", None)
        if check_source is not None:
            problems.extend(f"task {task.sequence}: {issue}" for issue in check_source(fields))
        check = getattr(adapter, "proof_leaf_problems", None)
        if check is not None:
            problems += [f"task {task.sequence}: {problem}" for problem in check(metadata["leaves"])]
        row = labels.get((task.sequence, None))
        skipped = fields.get("checks_skip_reason")
        tasks_out.append({"sequence": task.sequence, "action": task.action, "device": task.host,
                          "label": _label(row), "checks_skipped": skipped if skipped in SKIPPED_CHECKS else None})
        own = sorted((cid for cid, record in contributions.items()
                      if expressions[record["expression"]]["sequence"] == task.sequence), key=_order(contributions, expressions))
        locations = _source_locations(own, contributions, expressions)
        revoked_rule = getattr(adapters.for_action(task.action), "revoked_proof_rule", None)
        for leaf in metadata["leaves"]:
            if not isinstance(leaf, Mapping) or leaf.get("path") not in written:
                continue
            path = leaf["path"]
            record = {"id": f"{task.sequence}:{path}", "sequence": task.sequence, "action": task.action,
                      "device": task.host, "path": path, "entry": None,
                      "label": _label(labels.get((task.sequence, path)))}
            revoked = revoked_rule(path) if revoked_rule and leaf.get("role") == "sources" else None
            if revoked is not None:
                record["no_claim"] = {"reason": NO_CLAIM_RULES[revoked], "rule": revoked, "vaulted": path in vaulted}
            elif "no_claim" in leaf:
                # Vault handling is the one exclusion classification adds to a no-claim leaf.
                record["no_claim"] = {"reason": leaf.get("no_claim"), "rule": leaf.get("rule"),
                                      "vaulted": path in vaulted}
            elif leaf.get("role") in ("sources", "entry_state"):
                adapter = adapters.for_action(task.action)
                links = adapter.proof_source_links(path, fields)
                demands = _source_demands(links, locations, leaf["role"])
                record["requirement"] = {"role": leaf["role"], "demands": demands}
                if leaf["role"] == "sources":
                    for cid in demands:
                        contributions[cid]["origins"].append(record["id"])
            elif leaf.get("role") == "state":
                record["requirement"] = {"role": "state", "demands": own}
            else:
                position = leaf.get("entry")
                entries = metadata["entries"]
                expression = by_entry.get((task.sequence, position)) if isinstance(position, int) else None
                if expression is not None and 0 <= position < len(entries):
                    record["entry"] = entries[position].get("entry")
                if leaf.get("role") == "entry":
                    # Every value of its own entry, written or implied. The leaf is not their
                    # written origin, so an implied value keeps its rule.
                    demands = sorted((cid for cid, item in contributions.items() if item["expression"] == expression),
                                     key=_order(contributions, expressions)) if expression is not None else []
                    record["requirement"] = {"role": "entry", "demands": demands}
                    leaves.append(record)
                    continue
                demands = sorted(cid for cid, item in contributions.items()
                                 if item["expression"] == expression and item["attribute"] == leaf.get("attribute")
                                 and _text(item["component"]) == _text(leaf.get("component")))
                record["requirement"] = {"role": leaf.get("role"), "demands": demands}
                for cid in demands:
                    contributions[cid]["origins"].append(record["id"])
            leaves.append(record)
        for position, entry in enumerate(metadata["entries"]):
            expression = by_entry.get((task.sequence, position))
            for implicit in entry.get("implicit", ()) if isinstance(entry, Mapping) else ():
                for cid, item in contributions.items():
                    if (item["expression"] == expression and item["attribute"] == implicit.get("attribute")
                            and _text(item["component"]) == _text(implicit.get("component"))
                            and not item["origins"]):
                        item["rule"] = implicit.get("rule")
    for record in contributions.values():
        record["origins"] = sorted(set(record["origins"]))
        if record["origins"]:
            record["rule"] = None
    causes = {}
    for cid, fate in fates.items():
        if cid not in contributions:
            continue
        cause = fate["cause"]
        if cause is not None and cause not in expressions:
            # A writer outside the recorded categories cannot end a recorded contribution.
            problems.append(f"contribution {cid} names a cause outside the proof section")
        causes[cid] = fate
    section = {
        "version": PROOF_VERSION,
        "recipes": recipe_versions(categories),
        "tasks": sorted(tasks_out, key=lambda item: item["sequence"]),
        "expressions": sorted(expressions.values(), key=lambda item: (item["category"], item["index"])),
        "contributions": sorted(contributions.values(), key=lambda item: item["id"]),
        "leaves": sorted(leaves, key=lambda item: (item["sequence"], item["path"])),
        "fates": [causes[cid] for cid in sorted(causes)],
        "gaps": sorted(({"sequence": sequence, "attribute": attribute} for sequence, attribute in gaps
                        if any(task.sequence == sequence for task in migrated)),
                       key=lambda item: (item["sequence"], item["attribute"])),
        "build_problems": sorted(set(problems)),
    }
    if records is not None:
        writers = {record["sequence"] for record in expressions.values()} | {task.sequence for task in migrated}
        section["source"], missing = _source(records, sorted(writers))
        section["build_problems"] = sorted(set(problems) | set(missing))
    return json.loads(json.dumps(section, sort_keys=True))


def _source_locations(own, contributions, expressions):
    locations = {}
    for cid in own:
        record = contributions[cid]
        entry = expressions[record["expression"]]["entry"]
        locations.setdefault((entry, record["attribute"], _text(record["component"])), []).append(cid)
        locations.setdefault((entry, None, _text(None)), []).append(cid)
    return locations


def _source_demands(links, locations, role):
    """Resolve the adapter's source locations against this task's actual contributions."""
    demands = set()
    for entry, attribute, component in links:
        if attribute is None and (role != "entry_state" or component is not None):
            raise ProofError("only an entry state may select all values of its entry")
        found = locations.get((entry, attribute, _text(component)))
        if not found:
            raise ProofError(f"a source location in {entry} has no matching contribution")
        demands.update(found)
    return sorted(demands)


def _label(row) -> dict:
    if row is None:
        return {"disposition": None, "reason": None}
    return {"disposition": row["disposition"], "reason": row["reason"]}


def _order(contributions, expressions):
    def key(cid):
        record = contributions[cid]
        expression = expressions[record["expression"]]
        return (expression["category"], expression["index"], record["attribute"], _text(record["component"]))
    return key


def row_hash(obligation, row) -> str:
    return digest({"obligation": {"id": obligation.obligation_id, "category": obligation.category,
                                  "kind": obligation.kind, "device": obligation.device,
                                  "cell": obligation.cell.to_dict(), "peer": obligation.peer,
                                  "expected": canonical(obligation.expected)},
                   "row": row.to_dict()}, 32)


def _unguard(expected, guard, value):
    if guard is None:
        return expected
    if guard == "membership":
        match = c.Equals(value)
        parent = c.Conditional(((c.FieldIn("parent_being_deleted", frozenset({True})), c.OneOf(frozenset())),
                                (None, match)))
        guarded = c.Conditional(((c.FieldIn("vrf", frozenset({value})), parent), (None, match)))
        return match if expected == guarded else None
    pair = GUARDS[guard]
    if (not isinstance(expected, c.Conditional) or len(expected.alternatives) != 2
            or tuple(expected.alternatives[0]) != pair or expected.alternatives[1][0] is not None):
        return None
    return expected.alternatives[1][1]


def matches(recipe: Recipe, contribution: Mapping, subject: c.SubjectKey, category: str, obligation, row) -> bool:
    """Say whether this actual row proves this contribution under this recipe."""
    if (recipe.category != category or obligation.category != category or obligation.kind not in recipe.kinds
            or obligation.subject != subject or obligation.device != subject.device
            or obligation.cell != subject.cell
            or row.field != (recipe.row_field or recipe.attribute) or contribution["attribute"] != recipe.attribute
            or contribution["polarity"] != recipe.polarity or row.polarity is not recipe.row_polarity
            or row.temporal != recipe.temporal or row.ceiling != recipe.ceiling):
        return False
    if isinstance(row, c.SetRow):
        if row.scope.device != subject.device or row.scope.cell != subject.cell or recipe.form != "typed":
            return False
    elif not isinstance(row, c.Row) or row.subject != subject:
        return False
    if recipe.form == "typed":
        return recipe.row_check is not None and recipe.row_check(contribution, subject, obligation, row)
    if row.evidence is not None:
        # The row reads its value from another record, so it says nothing about this
        # subject. No recipe declares a source mapping; one that reads a reference must
        # declare that mapping and check it here first.
        return False
    inner = _unguard(row.expected, recipe.guard, contribution["value"])
    if inner is None:
        return False
    component, value = contribution["component"], contribution["value"]
    comparison = obligation.expected.get("comparison") if isinstance(obligation.expected, Mapping) else None
    if recipe.form == "comparison":
        # A stronger exact check also includes every member a merged input required.
        if comparison == "exact":
            return isinstance(inner, c.OrderedEquals) and (value in ("exact", "contains") or value == ["exact"])
        return (comparison == "contains" and value == "contains"
                and isinstance(inner, c.OrderedSubsequence) and not inner.partial)
    if recipe.exact_flag is not None:
        flag = obligation.expected.get(recipe.exact_flag)
        if not isinstance(flag, bool):
            return False
        comparison = "exact" if flag else "contains"
    if recipe.exact_kind and comparison is None:
        comparison = "exact"
    if recipe.form == "equals":
        if component is not None or (recipe.value_none is not None and (value is None) != recipe.value_none):
            return False
        return isinstance(inner, c.Equals) and _text(inner.value) == _text(value)
    if recipe.form == "member":
        if _component_form(component) != "member":
            return False
        exact = isinstance(inner, c.OrderedEquals) and comparison == "exact"
        contains = (isinstance(inner, c.OrderedSubsequence) and not inner.partial and comparison == "contains")
        return (exact or contains) and any(_text(item) == _text(value) for item in inner.items)
    # The whole value: a replacing write's exact set, or a platform default set.
    if _component_form(component) != "exact" and not (component is None and recipe.polarity == "default"):
        return False
    return (isinstance(inner, c.OrderedEquals) and comparison == "exact"
            and _text(list(inner.items)) == _text(sorted(value, key=_text)))


def _support_rows(contribution, subject, category, obligations):
    module_name = _RECIPE_MODULES.get(category)
    module = importlib.import_module(module_name) if module_name else None
    required_fields = getattr(module, "required_proof_fields", None)
    rules = recipes(category)
    for obligation in sorted(obligations, key=lambda item: item.obligation_id):
        if obligation.category != category or obligation.subject != subject:
            continue
        required = required_fields(contribution, obligation) if required_fields else None
        found = {}
        for recipe in rules:
            for row in obligation.rows:
                if matches(recipe, contribution, subject, category, obligation, row):
                    found[row.field] = {"contribution": contribution["id"], "recipe": recipe.recipe_id,
                                        "obligation": obligation.obligation_id, "field": row.field,
                                        "row": row_hash(obligation, row)}
                    if required is None:
                        return [found[row.field]]
        if required and all(field in found for field in required):
            return [found[field] for field in required]
    return []


def find_support(contribution, subject, category, obligations):
    found = _support_rows(contribution, subject, category, obligations)
    return found[0] if found else None


def _check_structure(section) -> None:
    """Refuse a malformed section before any resolution is read from it."""
    if not isinstance(section, Mapping) or section.get("version") != PROOF_VERSION:
        raise ProofError("unknown proof contract version")
    required = {"version", "recipes", "tasks", "expressions", "contributions", "leaves", "fates", "gaps",
                "build_problems"}
    if not required <= set(section):
        raise ProofError("proof section is missing a part")
    for name in required - {"version", "recipes"}:
        if not isinstance(section[name], list):
            raise ProofError(f"proof section part {name} is not a list")
    categories = {item.get("category") for item in section["expressions"]}
    if section["recipes"] != recipe_versions({name for name in categories if isinstance(name, str)}):
        raise ProofError("proof section names unsupported recipe versions")


def _composition_reasons(section, composed):
    """Recompute category limits that depend on the final composed subjects."""
    from ansible_collections.converg.verify.plugins.plugin_utils import adapters
    from ansible_collections.converg.verify.plugins.plugin_utils.records import CapturedTask

    hooks = {task['sequence']: hook for task in section['tasks']
             if (hook := getattr(adapters.for_action(task['action']), 'proof_withdrawn_rows', None))}
    if not hooks:
        return {}, {}
    if composed is None:
        _trace, composed = replay(section)
    reasons = {}
    for item in section.get('source', {}).get('records', ()):
        seq = item['sequence']
        if seq in hooks:
            task = CapturedTask.from_dict({'sequence': seq, **item['task']})
            for writer, path, reason in hooks[seq](task, composed):
                if seq != writer or reason not in coverage.AVAILABILITY_REASONS:
                    raise ProofError('invalid composition withholding reason')
                reasons[seq, path] = reason
    contexts = {}
    for item in composed:
        contexts.setdefault(item.category, {})[item.subject] = item
    return reasons, contexts


def resolve(section, obligations, *, composed=None) -> tuple[list[dict], list[str]]:
    """Resolve every leaf from the stored section and the final obligations.

    Pure: the planner uses it to build the plan, and `verify_plan` uses it again on the
    stored plan. Returns the resolutions and the integrity problems.
    """
    _check_structure(section)
    problems = list(section["build_problems"])
    expressions = {item["id"]: item for item in section["expressions"]}
    contributions = {item["id"]: item for item in section["contributions"]}
    leaves = {item["id"]: item for item in section["leaves"]}
    tasks = {item.get("sequence"): item for item in section["tasks"]}
    if (len(expressions) != len(section["expressions"]) or len(contributions) != len(section["contributions"])
            or len(leaves) != len(section["leaves"]) or len(tasks) != len(section["tasks"])):
        raise ProofError("proof section repeats an identity")
    fates = {}
    for fate in section["fates"]:
        if fate.get("contribution") in fates:
            raise ProofError("a contribution has more than one fate")
        fates[fate.get("contribution")] = fate
    if set(fates) != set(contributions):
        raise ProofError("a fate names no contribution, or a contribution has no fate")
    problems += _fate_problems(fates, contributions, expressions)
    problems += _identity_problems(tasks, expressions)
    context = _contexts(section, contributions, expressions)
    for cid, record in sorted(contributions.items()):
        expression = expressions.get(record.get("expression"))
        if expression is None:
            raise ProofError("a contribution names no expression")
        origins = record.get("origins")
        if (not isinstance(origins, list) or not all(isinstance(item, str) for item in origins)
                or origins != sorted(set(origins))):
            problems.append(f"contribution {cid} does not list its origins once each, in order")
            continue
        if origins and record.get("rule") is not None:
            # A written value never also carries an implicit explanation.
            problems.append(f"contribution {cid} has written origins and an implicit rule")
        if is_migrated(expression["action"]) and not record["origins"] and not _implicit_holds(record, expression, context(expression).fields):
            problems.append(f"contribution {cid} of task {expression['sequence']} has no origin")
        for origin in record["origins"]:
            leaf = leaves.get(origin)
            if leaf is None or cid not in (leaf.get("requirement") or {}).get("demands", ()):
                problems.append(f"contribution {cid} names an origin that does not demand it")
    for leaf in section["leaves"]:
        requirement = leaf.get("requirement") or {}
        if requirement.get("role") in ("identity", "value", "sources"):
            for cid in requirement.get("demands", ()):
                if cid in contributions and leaf["id"] not in contributions[cid]["origins"]:
                    problems.append(f"leaf {leaf['path']} of task {leaf['sequence']} demands a value that does not name it")
    resolutions = []
    verified_tasks = set()
    support_cache = {}
    withdrawn, composed = _composition_reasons(section, composed)
    for leaf in sorted(section["leaves"], key=lambda item: (item["sequence"], item["path"])):
        result = _resolve_leaf(leaf, tasks, contributions, expressions, fates, obligations, section, context(leaf),
                               withheld=withdrawn.get((leaf["sequence"], leaf["path"])),
                               composed=composed, support_cache=support_cache)
        if result["disposition"] == "integrity":
            problems.append(f"leaf {leaf['path']} of task {leaf['sequence']} ({leaf['action']}) on "
                            f"{leaf['device']} has no valid proof: {result['detail']}")
        if result["disposition"] == "verified":
            verified_tasks.add(leaf["sequence"])
        resolutions.append(result)
    for task in section["tasks"]:
        label = task["label"]
        base = {"sequence": task["sequence"], "path": None, "cause": None, "support": [], "gaps": [], "detail": ""}
        if label != _task_label(task, section["leaves"]):
            problems.append(f"task {task['sequence']} has a candidate label its leaves do not give")
            resolutions.append({**base, "disposition": "integrity", "reason": None,
                                "detail": "the candidate label is not the one the task's leaves give"})
        elif label["disposition"] != "verified":
            resolutions.append({**base, **label})
        elif task["sequence"] in verified_tasks:
            resolutions.append({**base, "disposition": "verified", "reason": None})
        else:
            resolutions.append({**base, "disposition": "unclaimed", "reason": "no_subject_in_scope"})
    resolutions.sort(key=lambda item: (item["sequence"], item["path"] is not None, item["path"] or ""))
    return json.loads(json.dumps(resolutions, sort_keys=True)), sorted(set(problems))


def _identity_problems(tasks, expressions) -> list[str]:
    """Each task, and each expression of a migrated action, must name one task the same way.

    An expression of a migrated action belongs to the task with its sequence, has that
    task's action and effective device, and records the entry it came from. The entry
    follows the grammar the action's adapter declares, no two expressions of a task share
    one, and the platform is the adapter's. These checks refuse impossible source records;
    they cannot recover which original entry an expression came from. Any other
    expression names no migrated task and no entry.
    """
    from ansible_collections.converg.verify.plugins.plugin_utils import adapters

    found = []
    entries = set()
    for sequence, task in sorted(tasks.items(), key=lambda item: str(item[0])):
        if (type(sequence) is not int or not is_migrated(task.get("action"))  # pylint: disable=unidiomatic-typecheck
                or not isinstance(task.get("device"), str) or not task["device"]
                or task.get("checks_skipped", "") not in (None, *SKIPPED_CHECKS)):
            found.append(f"task {sequence} does not name a migrated action and its device")
    for identity, expression in sorted(expressions.items()):
        sequence, ordinal = expression.get("sequence"), expression.get("ordinal")
        if identity != f"e{sequence}.{ordinal}":
            found.append(f"expression {identity} does not carry its canonical identity")
        if expression.get("sources") != [sequence]:
            # Compilation gives each expression its own task as its only source.
            found.append(f"expression {identity} does not name its own task as its source")
        task = tasks.get(sequence)
        entry = expression.get("entry")
        if is_migrated(expression.get("action")):
            if (task is None or task["action"] != expression["action"]
                    or task["device"] != (expression.get("subject") or {}).get("device")):
                found.append(f"expression {identity} does not belong to its task's action and device")
            adapter = adapters.for_action(expression["action"])
            if not isinstance(entry, str) or not entry:
                found.append(f"expression {identity} of task {sequence} has no valid entry")
            elif not re.fullmatch(getattr(adapter, "proof_entry_pattern", None) or r"(?!)", entry):
                found.append(f"expression {identity} of task {sequence} has an entry its action does not declare")
            elif (sequence, entry) in entries:
                found.append(f"expression {identity} of task {sequence} repeats the entry of another expression")
            else:
                entries.add((sequence, entry))
            if expression.get("platform") != getattr(adapter, "platform", None):
                found.append(f"expression {identity} does not name the platform its action declares")
        elif task is not None or entry is not None:
            found.append(f"expression {identity} of another action claims a migrated task or an entry")
    return found


def _implicit_holds(record, expression, fields) -> bool:
    """Check an implicit origin by its rule's predicate, not by its name."""
    rule, component = record.get("rule"), record.get("component")
    replaced = expression.get("state") == "replaced"
    if rule == "vrf_definition_form":
        return record["attribute"] == "cli_format" and record["value"] == "new" and component is None
    if rule == "replaced_resets_unnamed":
        return replaced and component is None and record["value"] is None
    if rule == "replaced_assigns_set":
        return replaced and component == {"exact": True}
    if rule == "family_target_comparison":
        mode = "exact" if replaced else "contains"
        return (expression["category"] == "vrf_af" and record["attribute"] == "configured_rt_comparison"
                and ((component == {"member": mode} and record["value"] == mode)
                     or (replaced and component == {"exact": True} and record["value"] == [mode])))
    if rule == "platform_default":
        return record["polarity"] == "default"
    from ansible_collections.converg.verify.plugins.plugin_utils import adapters
    adapter = adapters.for_action(expression["action"])
    from_fields = getattr(adapter, "proof_implicit_from_fields", None)
    if from_fields is not None:
        return from_fields(rule, record, expression, fields)
    check = getattr(adapter, "proof_implicit_holds", None)
    return bool(check and check(rule, record, expression))


def _fate_problems(fates, contributions, expressions) -> list[str]:
    found = []
    live = {}
    for cid, fate in sorted(fates.items()):
        outcome, cause = fate.get("outcome"), fate.get("cause")
        record = contributions[cid]
        own = expressions[record["expression"]]
        if outcome not in OUTCOMES:
            found.append(f"contribution {cid} has an unexplained loss")
            continue
        if outcome in DEAD:
            writer = expressions.get(cause)
            if writer is None or writer["category"] != own["category"] or writer["index"] <= own["index"]:
                found.append(f"contribution {cid} has an inconsistent fate")
            if fate.get("key") is not None:
                found.append(f"contribution {cid} has an inconsistent fate")
            continue
        if cause is not None or not isinstance(fate.get("key"), str):
            found.append(f"contribution {cid} has an inconsistent fate")
            continue
        group = (own["category"], _text(own["subject"]), record["attribute"], record["polarity"], fate["key"])
        live.setdefault(group, []).append((cid, outcome))
    for group, members in sorted(live.items()):
        values = {_text(contributions[cid]["value"]) for cid, _outcome in members}
        outcomes = {outcome for _cid, outcome in members}
        if len(values) != 1 or (len(members) > 1) != (outcomes == {COALESCED}) or (
                len(members) == 1 and outcomes != {LIVE}):
            found.append(f"contributions {', '.join(cid for cid, _outcome in members)} have an inconsistent fate")
    return found


def _cause(fate, expressions) -> dict | None:
    writer = expressions.get(fate.get("cause"))
    if writer is None:
        return None
    return {"sequence": writer["sequence"], "action": writer["action"], "expression": writer["id"],
            "entry": writer["entry"], "key": writer["subject"]["key"]}


@dataclass(frozen=True)
class LeafContext:
    """What a no-claim predicate may read about one leaf.

    `declared` is the leaf's record in the capture metadata the section keeps, which the
    source check compiles again. The rest comes from the section and its replay: the
    task's leaves by path, its contributions by ID, and each entry of its expressions with
    the IDs of the values that entry holds.
    """

    declared: Mapping | None
    leaves: Mapping[str, Mapping]
    contributions: Mapping[str, Mapping]
    entries: Mapping[str, list]
    fields: Mapping | None = None
    locations: Mapping | None = None


def _capture_context(section):
    """Index the original fields and leaf declarations by task sequence."""
    found, captured = {}, {}
    source = section.get("source")
    records = source.get("records") if isinstance(source, Mapping) else None
    for item in records if isinstance(records, list) else ():
        task = item.get("task") if isinstance(item, Mapping) else None
        fields = task.get("fields") if isinstance(task, Mapping) else None
        if isinstance(fields, Mapping):
            captured[item.get("sequence")] = fields
        metadata = fields.get("proof") if isinstance(fields, Mapping) else None
        leaves = metadata.get("leaves") if isinstance(metadata, Mapping) else None
        for leaf in leaves if isinstance(leaves, list) else ():
            if isinstance(leaf, Mapping) and isinstance(leaf.get("path"), str):
                found.setdefault((item.get("sequence"), leaf["path"]), leaf)
    return found, captured


def _contexts(section, contributions, expressions):
    """A function that gives the context of one leaf."""
    declared, fields = _capture_context(section)
    leaves, owned, entries = {}, {}, {}
    for leaf in section["leaves"]:
        leaves.setdefault(leaf.get("sequence"), {})[leaf.get("path")] = leaf
    for expression in expressions.values():
        if expression.get("entry") is not None:
            entries.setdefault(expression.get("sequence"), {}).setdefault(expression["entry"], [])
    for cid, record in sorted(contributions.items()):
        expression = expressions.get(record.get("expression"))
        if expression is None:
            continue
        owned.setdefault(expression.get("sequence"), {})[cid] = record
        if expression.get("entry") is not None:
            entries[expression["sequence"]][expression["entry"]].append(cid)

    locations = {seq: _source_locations(records, contributions, expressions) for seq, records in owned.items()}

    def context(leaf) -> LeafContext:
        sequence = leaf.get("sequence")
        return LeafContext(declared.get((sequence, leaf.get("path"))), leaves.get(sequence, {}),
                           owned.get(sequence, {}), entries.get(sequence, {}), fields.get(sequence), locations.get(sequence, {}))
    return context


def _resolve_leaf(leaf, tasks, contributions, expressions, fates, obligations, section, context=None, *,
                  withheld, composed, support_cache) -> dict:
    base = {"sequence": leaf["sequence"], "path": leaf["path"], "cause": None, "support": [], "gaps": [],
            "detail": ""}
    label = leaf.get("label") or {}

    def integrity(detail):
        return {**base, "disposition": "integrity", "reason": None, "detail": detail}

    task = tasks.get(leaf["sequence"])
    if (task is None or not isinstance(leaf["path"], str) or leaf.get("id") != f"{leaf['sequence']}:{leaf['path']}"
            or leaf.get("action") != task["action"] or leaf.get("device") != task["device"]):
        return integrity("the leaf does not name its task's identity, action and device")
    if ("no_claim" in leaf) == ("requirement" in leaf):
        return integrity("the leaf has neither a requirement nor a declared no-claim")
    if "requirement" in leaf:
        # The role is derived from the path before any label or demand is read.
        role = (leaf["requirement"] or {}).get("role") if isinstance(leaf["requirement"], Mapping) else None
        if role != _declared_role(leaf["action"], leaf["path"], leaf.get("entry")) or (
                role == "state" and leaf.get("entry") is not None):
            return integrity("the adapter does not declare this role for the leaf's path")
    # Every leaf is checked against every no-claim predicate, whatever its stored label: a
    # leaf a rule covers can never carry a requirement.
    if "requirement" in leaf and any(_no_claim_holds(leaf["action"], rule, leaf["path"], context)
                                     for rule in NO_CLAIM_RULES):
        return integrity("a declared no-claim rule covers this leaf, so it cannot carry a requirement")
    if "no_claim" in leaf:
        # A rule is checked by its predicate on this path.
        declared = leaf["no_claim"]
        if (not isinstance(declared, Mapping) or set(declared) != {"reason", "rule", "vaulted"}
                or type(declared["vaulted"]) is not bool):  # pylint: disable=unidiomatic-typecheck
            return integrity("the declared no-claim is malformed")
        if NO_CLAIM_RULES.get(declared.get("rule")) != declared.get("reason"):
            return integrity("the declared no-claim rule does not give that reason")
        if not _no_claim_holds(leaf["action"], declared["rule"], leaf["path"], context):
            return integrity("the declared no-claim rule does not cover this leaf")
    derived = _leaf_label(leaf)
    if label != derived:
        return integrity("the candidate label is not the one the leaf's declaration gives")
    if "no_claim" in leaf:
        return {**base, "disposition": "unclaimed", "reason": derived["reason"] or leaf["no_claim"]["reason"]}
    if label.get("disposition") != "verified":
        # Only a leaf coverage cannot spell gets here; it has no row to publish.
        return {**base, "disposition": label.get("disposition"), "reason": label.get("reason")}
    requirement = leaf["requirement"]
    role, demands = requirement.get("role"), requirement.get("demands")
    if role not in ROLES or not isinstance(demands, list) or not (demands or withheld):
        return integrity("the requirement has no contribution")
    if demands != sorted(set(demands)) and role not in ("state", "entry"):
        return integrity("the requirement repeats or misorders a contribution")
    for cid in demands:
        record = contributions.get(cid)
        if record is None:
            return integrity("the requirement names a missing contribution")
        expression = expressions[record["expression"]]
        if expression["sequence"] != leaf["sequence"]:
            return integrity("the requirement names another task's contribution")
        if expression["action"] != leaf["action"] or expression["subject"]["device"] != leaf["device"]:
            return integrity("the requirement names a contribution of another action or device")
    if role == "state":
        own = sorted((cid for cid, record in contributions.items()
                      if expressions[record["expression"]]["sequence"] == leaf["sequence"]),
                     key=_order(contributions, expressions))
        if demands != own:
            return integrity("the state requirement is not the task's whole set of effects")
        base["gaps"] = sorted(item["attribute"] for item in section["gaps"] if item["sequence"] == leaf["sequence"])
    elif role in ("sources", "entry_state"):
        from ansible_collections.converg.verify.plugins.plugin_utils import adapters
        if context is None or context.fields is None or leaf["entry"] is not None:
            return integrity("the source requirement lacks its capture context")
        links = adapters.for_action(leaf["action"]).proof_source_links(leaf["path"], context.fields)
        if demands != _source_demands(links, context.locations, role):
            return integrity("the requirement does not match every source location of this input")
    elif role == "entry":
        entry_values = sorted((cid for cid, record in contributions.items()
                               if expressions[record["expression"]]["sequence"] == leaf["sequence"]
                               and expressions[record["expression"]]["entry"] == leaf["entry"]),
                              key=_order(contributions, expressions))
        if demands != entry_values:
            return integrity("the entry requirement is not every value of its entry")
    else:
        feeds = _feeds(leaf["action"])
        relative = _relative(leaf["path"], leaf.get("entry"))
        for cid in demands:
            record = contributions[cid]
            expression = expressions[record["expression"]]
            if expression["entry"] is None or expression["entry"] != leaf.get("entry"):
                return integrity("the requirement names a contribution outside the leaf's entry")
            feed = feeds.get(relative)
            # A path feeds one declared attribute, or one of a declared set when its written
            # selectors choose the slot.
            if feed is None or record["attribute"] not in ({feed} if isinstance(feed, str) else feed):
                return integrity("the requirement does not match the attribute the leaf feeds")
            wanted = "member" if _is_set(expression["category"], record["attribute"]) else "scalar"
            if _component_form(record["component"]) != wanted:
                return integrity("the requirement does not match the part of the value the leaf feeds")
    ordered = sorted(demands, key=_order(contributions, expressions))
    if withheld:
        ended = next((fates[cid] for cid in ordered if fates[cid]["outcome"] in DEAD), None)
        cause = {**_cause(ended, expressions), "outcome": ended["outcome"]} if ended else None
        return {**base, "disposition": "unclaimed", "reason": withheld, "cause": cause}
    for cid in ordered:
        fate = fates[cid]
        if fate["outcome"] in DEAD:
            cause = _cause(fate, expressions)
            reason = SAME_TASK if cause["sequence"] == leaf["sequence"] else LATER_TASK
            return {**base, "disposition": "unclaimed", "reason": reason, "cause": {**cause, "outcome": fate["outcome"]}}
        if fate["outcome"] not in (LIVE, COALESCED):
            return integrity("a contribution was lost without a recorded cause")
    for cid in ordered:
        record = contributions[cid]
        expression = expressions[record["expression"]]
        for rule in WITHHOLDING.get(expression["category"], ()):
            reason = rule(record, expression)
            if reason is not None:
                if reason not in coverage.AVAILABILITY_REASONS:
                    return integrity("a withholding rule gave an undeclared reason")
                return {**base, "disposition": "unclaimed", "reason": reason}
    support = []
    for cid in ordered:
        record = contributions[cid]
        expression = expressions[record["expression"]]
        from ansible_collections.converg.verify.plugins.plugin_utils import adapters
        group = getattr(adapters.for_action(expression["action"]), 'proof_support', None)
        if group is not None:
            if cid not in support_cache:
                rows, reason = group(record, expression, obligations, composed.get(expression["category"], {}))
                support_cache[cid] = ([
                    {"contribution": cid, "recipe": recipe, "obligation": item.obligation_id,
                     "field": row.field, "row": row_hash(item, row)} for recipe, item, row in rows
                ], reason)
            found, reason = support_cache[cid]
            if reason:
                if reason not in coverage.AVAILABILITY_REASONS:
                    return integrity("a row recipe gave an undeclared withholding reason")
                return {**base, 'disposition': 'unclaimed', 'reason': reason}
            if not found:
                return integrity(f"no declared recipe row proves its {record['attribute']} contribution")
            support.extend(found)
            continue
        record = {**record, "live_component": json.loads(fates[cid]["key"])}
        if cid not in support_cache:
            support_cache[cid] = _support_rows(record, _subject(expression["subject"]), expression["category"], obligations)
        found = support_cache[cid]
        if not found:
            module_name = _RECIPE_MODULES.get(expression["category"])
            module = importlib.import_module(module_name) if module_name else None
            check = getattr(module, "withheld_contribution", None)
            reason = check(record, _subject(expression["subject"]), obligations) if check is not None else None
            if reason in coverage.AVAILABILITY_REASONS:
                return {**base, "disposition": "unclaimed", "reason": reason}
            return integrity(f"no declared recipe row proves its {record['attribute']} contribution")
        support.extend(found)
    return {**base, "disposition": "verified", "reason": None, "support": support}


VAULTED = "vaulted_value"
NOT_ADMITTED = "no_admission_for_leaf"


def _leaf_label(leaf) -> dict:
    """The candidate label classification gives a recorded leaf, derived from the record.

    A leaf with a requirement is a candidate for verified. A no-claim leaf is unclaimed
    with its rule's reason, or with the vault reason when its value came from a vault. A
    leaf coverage cannot spell has no row and so no label.
    """
    if not coverage.spellable_path(leaf["path"]):
        return {"disposition": None, "reason": None}
    if "requirement" in leaf:
        return {"disposition": "verified", "reason": None}
    declared = leaf["no_claim"]
    return {"disposition": "unclaimed", "reason": VAULTED if declared["vaulted"] else declared["reason"]}


def _task_label(task, leaves) -> dict:
    """The candidate label of a task row, derived the way classification derives it.

    A supported task is a candidate for verified. A leaf coverage cannot spell makes it
    unclaimed, with the skipped-checks reason when classification could not check the
    written leaves.
    """
    if any(not coverage.spellable_path(leaf["path"]) for leaf in leaves if leaf["sequence"] == task["sequence"]):
        skipped = task.get("checks_skipped")
        return {"disposition": "unclaimed",
                "reason": f"written_leaf_and_alias_checks_skipped_{skipped}" if skipped else NOT_ADMITTED}
    return {"disposition": "verified", "reason": None}


def _no_claim_holds(action: str, rule: str, path: str, context: LeafContext | None = None) -> bool:
    from ansible_collections.converg.verify.plugins.plugin_utils import adapters

    check = getattr(adapters.for_action(action), "proof_no_claim_holds", None)
    return bool(check is not None and check(rule, path, context))


def _is_set(category: str, attribute: str) -> bool:
    """Whether the attribute is a set, whose written leaves each feed one member."""
    from ansible_collections.converg.verify.plugins.plugin_utils.categories import get

    return get(category).attribute(attribute).kind is c.Kind.SET


def _relative(path: str, entry: str | None) -> str:
    if entry is None or not path.startswith(entry + "."):
        return ""
    return re.sub(r"\[\d+\]", "[]", path[len(entry) + 1:])


def apply(coverage_rows: list[dict], section: dict, resolutions: list[dict]) -> list[str]:
    """Replace each candidate label of a migrated task by its resolution."""
    problems = []
    migrated = {task["sequence"] for task in section["tasks"]}
    by_key = {(item["sequence"], item["path"]): item for item in resolutions}
    for row in coverage_rows:
        if row["sequence"] not in migrated or row["disposition"] != "verified":
            continue
        result = by_key.get((row["sequence"], row["path"]))
        if result is None:
            problems.append(f"leaf {row['path']} of task {row['sequence']} has no declared origin")
            row.update(disposition="blocking", reason=None)
        elif result["disposition"] == "unclaimed":
            row.update(disposition="unclaimed", reason=result["reason"])
        elif result["disposition"] != "verified":
            row.update(disposition="blocking", reason=None)
    return problems


def void(coverage_rows: list[dict]) -> None:
    """A voided plan publishes no verified row for any task."""
    for row in coverage_rows:
        if row["disposition"] == "verified":
            row.update(disposition="blocking", reason=None)


def is_void(problems) -> bool:
    return any(code in VOIDING_PROBLEMS for code, _detail in problems)


def check_plan(plan: Mapping) -> None:
    """Recompute the stored resolutions and check the coverage that publishes them.

    Raises ProofError on any difference. A plan with a verified row of a migrated action
    and no proof section is refused too. Returns the traced categories, the replayed
    intents and the obligations sealed from them, so the caller can check their reads by
    the planning rules. Returns None for a plan with no proof section.
    """
    section = plan.get("proof")
    rows = plan.get("coverage") or []
    stored = {(item.get("code"), item.get("detail")) for item in plan.get("problems") or []}
    voided = any(code in VOIDING_PROBLEMS for code, _detail in stored)
    if voided and any(row.get("disposition") == "verified" for row in rows):
        # The void rule holds for every action, migrated or not, with or without a proof section.
        raise VoidedRow("a voided plan publishes a verified row")
    if section is None:
        if any(row.get("disposition") == "verified" and is_migrated(row.get("action")) for row in rows):
            raise ProofMissing("a verified row of a migrated action has no proof section")
        return None
    if not isinstance(section, Mapping) or set(section) != SECTION_PARTS:
        raise ProofError("proof section has missing or undeclared parts")
    _check_structure(section)
    trace, composed = replay(section)
    _compare_replay(trace, section)
    if not same(_derived_gaps(section, composed), section["gaps"]):
        # The gaps are derived from the ledger; a stored list that hides one is refused.
        raise ProofError("the stored default gaps differ from the replayed composition")
    traced = {record["category"] for record in section["expressions"]}
    _compare_intents(plan, composed, traced)
    obligations = _derive_obligations(plan, composed, traced)
    # Resolution reads the derived obligations, never the stored ones.
    resolutions, problems = resolve(section, obligations, composed=composed)
    if not same(resolutions, section["resolutions"]) or not same(problems, section["problems"]):
        raise ProofError("a stored resolution differs from the recomputed one")
    if problems and not voided:
        raise ProofError("a proof problem did not void the plan")
    tasks = {task["sequence"]: task for task in section["tasks"]}
    for row in rows:
        if row.get("sequence") not in tasks and is_migrated(row.get("action")) and row.get("disposition") == "verified":
            raise ProofError("a verified row of a migrated action has no resolution")
    _check_publication(section, tasks, resolutions, rows, voided)
    # Last, so each earlier check keeps its own diagnostic: the ledger must follow from
    # the captured records the section keeps.
    check_source(section)
    return traced, composed, obligations


SECTION_PARTS = frozenset({"version", "recipes", "tasks", "expressions", "contributions", "leaves", "fates", "gaps",
                           "build_problems", "resolutions", "problems", "source"})
_SHA256 = re.compile(r"[0-9a-f]{64}")


def _count(value) -> bool:
    return type(value) is int and value >= 0  # pylint: disable=unidiomatic-typecheck


def check_source(section: Mapping) -> None:
    """Compile the retained source again and refuse a ledger that does not follow from it.

    The kept records must be exactly the ledger's writers, in order, inside the capture.
    Each becomes a captured task again and runs through the real compile step with a
    fresh trace. The tasks, expressions, contributions and leaves that gives must be the
    stored ones; only the classification labels are left to `resolve`, which derives them
    from each leaf. This shows the ledger follows from the retained records. Whether those
    records are the sealed ones is checked against the spool (`planning.verify_source`).
    """
    from ansible_collections.converg.verify.plugins.plugin_utils import intent
    from ansible_collections.converg.verify.plugins.plugin_utils.records import CapturedTask

    source = section["source"]
    if (not isinstance(source, Mapping) or set(source) != {"capture", "records"}
            or not isinstance(source["capture"], Mapping) or set(source["capture"]) != {"record_count", "tasks_sha256"}
            or not _count(source["capture"]["record_count"]) or not isinstance(source["capture"]["tasks_sha256"], str)
            or not _SHA256.fullmatch(source["capture"]["tasks_sha256"]) or not isinstance(source["records"], list)):
        raise ProofError("the source part is malformed")
    sequences = []
    for item in source["records"]:
        if (not isinstance(item, Mapping) or set(item) != {"sequence", "sha256", "task"}
                or not _count(item["sequence"]) or not 1 <= item["sequence"] <= source["capture"]["record_count"]
                or not isinstance(item["sha256"], str) or not _SHA256.fullmatch(item["sha256"])
                or not isinstance(item["task"], Mapping) or set(item["task"]) != set(SOURCE_TASK_FIELDS)
                or not isinstance(item["task"]["fields"], Mapping)):
            raise ProofError("a source record is malformed")
        sequences.append(item["sequence"])
    writers = {item.get("sequence") for item in section["expressions"]} | {item.get("sequence") for item in section["tasks"]}
    if not all(_count(item) for item in writers) or sequences != sorted(writers):
        raise ProofError("the source records are not the ledger's writers in run order")
    try:
        tasks = [CapturedTask.from_dict({"sequence": item["sequence"], **json.loads(json.dumps(item["task"]))})
                 for item in source["records"]]
        trace = CompositionTrace()
        intent.compile_intent(tasks, trace=trace)
        rebuilt = build_section(trace, tasks, [], [(gap["sequence"], gap["attribute"]) for gap in section["gaps"]])
    except (intent.IntentCompilationError, intent.IntentConflict, ValueError, KeyError, TypeError,
            AttributeError) as error:
        raise ProofError("the stored ledger does not compile from its retained source") from error

    def unlabeled(items):
        return [{key: value for key, value in item.items() if key != "label"} for item in items]

    def unordered(items):
        # The spool stores a record with sorted keys, so the order of the assertions an
        # adapter emits can differ between the planner's input and the kept record. Each
        # attribute occurs once in an expression, so that order carries no meaning here.
        return [{**item, "assertions": sorted(item.get("assertions") or [], key=_text)} for item in items]

    if (not same(unordered(rebuilt["expressions"]), unordered(section["expressions"]))
            or not same(rebuilt["contributions"], section["contributions"])
            or not same(unlabeled(rebuilt["leaves"]), unlabeled(section["leaves"]))
            or not same(unlabeled(rebuilt["tasks"]), unlabeled(section["tasks"]))
            or not same(rebuilt["recipes"], section["recipes"])
            or not set(rebuilt["build_problems"]) <= set(section["build_problems"])):
        raise ProofError("the stored ledger does not compile from its retained source")


def _published(result, voided) -> tuple:
    """The coverage label that publishes one resolution."""
    disposition = result["disposition"]
    if disposition == "verified":
        return ("blocking", None) if voided else ("verified", None)
    if disposition == "integrity":
        return ("blocking", None)
    return disposition, result["reason"]


def _check_publication(section, tasks, resolutions, rows, voided) -> None:
    """Every coverage row of a migrated task publishes exactly one resolution of that task.

    A row is matched by task, effective device, action, path and label together, never by
    sequence and path alone. A row nothing resolves, a missing row and a repeated row are
    all refused. A leaf whose path coverage cannot spell has no row. Each default gap of
    the task has its own unclaimed row.
    """
    from collections import Counter

    wanted, found = Counter(), Counter()
    for gap in section["gaps"]:
        task = tasks[gap["sequence"]]
        wanted[(gap["sequence"], task["device"], task["action"], gap["attribute"], "unclaimed",
                "no_platform_default")] += 1
    for result in resolutions:
        sequence, path = result["sequence"], result["path"]
        if path is not None and not coverage.spellable_path(path):
            continue
        task = tasks[sequence]
        wanted[(sequence, task["device"], task["action"], path, *_published(result, voided))] += 1
        skipped = task.get("checks_skipped")
        if path is None and skipped is not None and task["label"]["disposition"] != "unclaimed":
            wanted[(sequence, task["device"], task["action"], None, "unclaimed",
                    f"written_leaf_and_alias_checks_skipped_{skipped}")] += 1
    for row in rows:
        sequence = row.get("sequence")
        if sequence not in tasks:
            continue
        found[(sequence, row.get("device"), row.get("action"), row.get("path"), row.get("disposition"),
               row.get("reason"))] += 1
    if found != wanted:
        raise ProofError("the coverage of a migrated task does not publish its resolutions")


def _plain_json(value: Any) -> Any:
    """The value as the plan digest reads it: JSON, so a tuple and a list are the same."""
    return json.loads(json.dumps(value, sort_keys=True))


def _compare_intents(plan: Mapping, composed, traced: set[str]) -> None:
    """Refuse stored final intents of a traced category that composition does not give.

    The final intents are a result of the ledger, so the stored ones must be exactly the
    replayed ones: every subject and cell of the category, whichever action wrote it, with
    each value and the order of each sequence kept. An extra, missing or changed intent is
    refused. Categories the ledger does not trace keep their earlier contract.
    """
    stored = [item for item in plan.get("intents") or []
              if not isinstance(item, Mapping) or item.get("category") in traced]
    if not same(stored, [item.to_dict() for item in composed]):
        raise ProofError("the stored intents differ from the replayed composition")


def _derive_obligations(plan: Mapping, composed, traced: set[str]) -> list:
    """Seal the obligations of the traced categories again and refuse stored ones that differ.

    The rule is the one seal and both decision boundaries use (`obligations.sealed`, with
    the sample count of the stored sampling policy), compared by `obligations.differences`:
    identity, kind, subject, expected values, the sample count and every row with its
    guards, polarity, temporal mode, ceiling and evidence, as canonical JSON text. An
    extra, missing or changed obligation is refused. Only the reads are left to the caller.
    """
    from ansible_collections.converg.verify.plugins.plugin_utils import obligations as derivation
    from ansible_collections.converg.verify.plugins.plugin_utils.observing import (
        ObservationPlanError,
        policy_from_plan,
    )

    try:
        required_samples = policy_from_plan(plan).required_samples
    except (ObservationPlanError, TypeError, ValueError, AttributeError) as error:
        raise ProofError("the stored sampling policy is not valid") from error
    try:
        derived = derivation.sealed(composed, required_samples)
    except (derivation.ObligationDerivationError, derivation.ObligationIdCollision) as error:
        raise ProofError("the replayed intents do not derive obligations") from error
    stored = [item for item in plan.get("obligations") or []
              if not isinstance(item, Mapping) or item.get("category") in traced]
    if derivation.differences(stored, derived):
        raise ProofError("the stored obligations differ from the derivation of the replayed intents")
    return derived


def _compare_replay(trace: CompositionTrace, section: Mapping) -> None:
    """Refuse a stored contribution, generation or fate that composition does not give."""
    replayed = json.loads(json.dumps(trace.contributions, sort_keys=True))
    stored = {item["id"]: item for item in section["contributions"]}
    if set(replayed) != set(stored):
        raise ProofError("the stored contributions differ from the replayed composition")
    for cid, record in stored.items():
        mine = {key: value for key, value in record.items() if key not in ("origins", "rule")}
        theirs = {key: value for key, value in replayed[cid].items() if key not in ("origins", "rule")}
        if not same(mine, theirs):
            raise ProofError("a stored contribution differs from the replayed composition")
    fates = json.loads(json.dumps(trace.fates(), sort_keys=True))
    if not same([fates[cid] for cid in sorted(fates)], section["fates"]):
        raise ProofError("a stored fate differs from the replayed composition")
    if not set(trace.problems) <= set(section["build_problems"]):
        raise ProofError("the replayed composition finds a problem the plan does not hold")
