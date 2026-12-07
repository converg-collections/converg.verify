# SPDX-License-Identifier: GPL-3.0-or-later
"""Put every captured task into exactly one fail-closed class.

A task on a network host is accepted only when converg can prove what kind of
task it was and, for a supported configuration action, can derive at least one
piece of verifiable intent. Unknown actions and ambiguous records remain named
unclaimed coverage; automation failures still block the verdict.
"""

from __future__ import annotations

import re
from copy import deepcopy
from dataclasses import dataclass

from ansible_collections.converg.verify.plugins.plugin_utils import (
    adapters,
    bindings,
    coverage,
    packs,
)
from ansible_collections.converg.verify.plugins.plugin_utils.adapting import (
    UnclaimedReasons,
    engine_state,
)
from ansible_collections.converg.verify.plugins.plugin_utils.contract import (
    STATE_SEMANTICS,
    Polarity,
)
from ansible_collections.converg.verify.plugins.plugin_utils.records import CapturedTask

SUPPORTED_CONFIG = "supported_config"
CHECK_MODE_CONFIG = "check_mode_config"
READ_ONLY = "read_only"
CONVERG_INTERNAL = "converg_internal"
STRUCTURAL = "structural"
SKIPPED = "skipped"
OUT_OF_SCOPE = "out_of_scope"
AUTOMATION_FAILED = "automation_failed"
UNSUPPORTED = "unsupported"
PLATFORM_CONFLICT = "platform_conflict"

ALL_CLASSES = frozenset(
    {
        SUPPORTED_CONFIG,
        CHECK_MODE_CONFIG,
        READ_ONLY,
        CONVERG_INTERNAL,
        STRUCTURAL,
        SKIPPED,
        OUT_OF_SCOPE,
        AUTOMATION_FAILED,
        UNSUPPORTED,
        PLATFORM_CONFLICT,
    }
)

BLOCKING_CLASSES = frozenset({AUTOMATION_FAILED, CHECK_MODE_CONFIG, PLATFORM_CONFLICT})

READ_ONLY_ACTIONS = frozenset(
    {
        "ansible.builtin.debug",
        "ansible.builtin.assert",
        "ansible.builtin.pause",
        "ansible.builtin.wait_for",
        "ansible.builtin.gather_facts",
        "ansible.builtin.setup",
    }
) | packs.read_only_actions()

STRUCTURAL_ACTIONS = frozenset(
    {
        "ansible.builtin.include_tasks",
        "ansible.builtin.import_tasks",
        "ansible.builtin.include_role",
        "ansible.builtin.import_role",
        "ansible.builtin.meta",
        "include_tasks",
        "import_tasks",
        "include_role",
        "import_role",
        "meta",
    }
)

CONVERG_PREFIX = "converg.verify."


@dataclass(frozen=True)
class Classification:
    klass: str
    reason: str
    availability_reason: str | None = None

    def __post_init__(self) -> None:
        if self.klass == UNSUPPORTED:
            if self.availability_reason not in coverage.AVAILABILITY_REASONS:
                raise ValueError("unsupported classification needs an availability reason")
        elif self.availability_reason is not None:
            raise ValueError("only unsupported classifications carry availability reasons")
        if not self.reason.strip():
            raise ValueError("a classification reason cannot be empty")


def _unclaimed_reasons(adapter, fields) -> UnclaimedReasons | None:
    """Validate all diagnostics together; None means the hook failed closed."""
    try:
        hook = getattr(adapter, "unclaimed_reasons", None)
        result = UnclaimedReasons(None, {}) if hook is None else hook(deepcopy(fields))
        if not isinstance(result, UnclaimedReasons):
            return None
        reasons = (*result.leaf_reasons.values(),)
        if result.task_reason is not None:
            reasons += (result.task_reason,)
        if any(reason not in coverage.AVAILABILITY_REASONS for reason in reasons):
            return None
        if any(not coverage.spellable_path(path) or path not in fields.get("leaf_paths", ())
               for path in result.leaf_reasons):
            return None
        return result
    except Exception:  # noqa: BLE001
        return None


def classify(task: CapturedTask, network_hosts: dict[str, str]) -> Classification:
    """Classify one captured task using its already resolved effective host."""
    action = task.action
    adapter = adapters.for_action(action)

    # Execution failures take precedence over evidence availability.
    if task.failed or task.unreachable:
        outcome = "was unreachable" if task.unreachable else "failed"
        ignored = " ignore_errors hid the failure from Ansible's summary." if task.ignored else ""
        return Classification(AUTOMATION_FAILED,
                              f"{_task_reference(task)} {outcome} on {task.host}.{ignored}")
    if (task.check_mode and not task.skipped and not action.startswith(CONVERG_PREFIX)
            and action not in READ_ONLY_ACTIONS and action not in STRUCTURAL_ACTIONS
            and (adapter is not None or task.host in network_hosts
                 or task.inventory_host in network_hosts)):
        return Classification(CHECK_MODE_CONFIG,
                              f"{_task_reference(task)} ran in check mode; configuration was not applied.")

    if _contains_template(task.host):
        return Classification(
            UNSUPPORTED,
            f"{_task_reference(task)} has unresolved effective host {task.host!r}. "
            "converg cannot tell which device the task targeted.",
            availability_reason="host_unresolved",
        )

    if action.startswith(CONVERG_PREFIX):
        return Classification(
            CONVERG_INTERNAL,
            f"{_task_reference(task)} is part of converg's own verification work.",
        )

    if task.skipped:
        return Classification(
            SKIPPED,
            f"{_task_reference(task)} was skipped and did not configure {task.host!r}.",
        )

    if adapter is not None and (not task.host or task.host not in network_hosts):
        return Classification(
            UNSUPPORTED,
            f"{_task_reference(task)} is a supported configuration action, but its "
            f"effective host {task.host!r} is not in the network host map. Add that "
            "effective host and its platform to the map, including delegated or "
            "dynamically added hosts.",
            availability_reason="host_not_declared",
        )

    inventory_host = task.inventory_host or task.host
    if task.host not in network_hosts and inventory_host not in network_hosts:
        return Classification(
            OUT_OF_SCOPE,
            f"{_task_reference(task)} targeted {task.host!r}, which is not a declared "
            "network host.",
        )

    if inventory_host in network_hosts and adapter is None and (
        action not in READ_ONLY_ACTIONS and action not in STRUCTURAL_ACTIONS
    ):
        return Classification(
            UNSUPPORTED,
            f"{_task_reference(task)} ran for inventory host {inventory_host!r} "
            f"with delegate {task.delegated_to!r}. converg cannot tell whether "
            "that task changed the device.",
            availability_reason=("no_pack_for_platform"
                                 if packs.canonical(network_hosts[inventory_host]) is None
                                 else "no_adapter_for_action"),
        )

    if action in STRUCTURAL_ACTIONS:
        return Classification(
            STRUCTURAL,
            f"{_task_reference(task)} controls Ansible task structure and does not "
            "configure the device directly.",
        )

    if action in READ_ONLY_ACTIONS:
        return Classification(
            READ_ONLY,
            f"{_task_reference(task)} is a known read-only action on {task.host}.",
        )

    declared_platform = str(network_hosts.get(task.host, network_hosts.get(inventory_host))).strip()
    platform = packs.canonical(declared_platform)
    if platform is None:
        return Classification(
            UNSUPPORTED,
            f"{_task_reference(task)} targets network host {task.host}, which declares "
            f"unsupported platform (type {type(declared_platform).__name__}). converg cannot select a pack "
            "for that host.",
            availability_reason="no_pack_for_platform",
        )

    # Unsupported actions retain their availability result, including delegated tasks.
    expected_platform = adapter.platform if adapter is not None else None
    if expected_platform is not None and expected_platform != platform:
        return Classification(
            PLATFORM_CONFLICT,
            f"{_task_reference(task)} is for {expected_platform}, but effective host "
            f"{task.host} declares {platform}.",
        )

    if adapter is None:
        return Classification(
            UNSUPPORTED,
            f"converg does not understand {_task_reference(task)} on network host "
            f"{task.host}. It cannot tell whether that task changed the device.",
            availability_reason="no_adapter_for_action",
        )

    if not task.args_available:
        return Classification(
            UNSUPPORTED,
            f"the arguments of {_task_reference(task)} on {task.host} were hidden by "
            "no_log, so converg cannot derive what it intended.",
            availability_reason="arguments_withheld",
        )

    fields = task.to_dict()["fields"]
    diagnostics = _unclaimed_reasons(adapter, fields)
    if diagnostics is None:
        return Classification(
            UNSUPPORTED,
            f"{_task_reference(task)} on {task.host} has invalid adapter availability diagnostics.",
            availability_reason="no_admission_for_leaf",
        )
    refusal_reason = diagnostics.task_reason or "no_admission_for_leaf"
    invalid_fields = adapter.invalid_fields(fields)
    vaulted = [path for path in fields.get("vaulted_paths", ())
               if path in invalid_fields or _claims(adapter, path)]
    if vaulted:
        return Classification(
            UNSUPPORTED,
            f"{_task_reference(task)} on {task.host} takes {', '.join(vaulted)} from a vault "
            "value. converg does not store vault values, so it cannot verify them.",
            availability_reason="vaulted_value",
        )
    if invalid_fields:
        return Classification(
            UNSUPPORTED,
            f"{_task_reference(task)} on {task.host} has field(s) that cannot become "
            f"verifiable intent: {', '.join(invalid_fields)}."
            + (" Alias and canonical arguments have different values."
               if fields.get("alias_conflicts") else ""),
            availability_reason=refusal_reason,
        )

    state = fields.get("state")
    if state not in adapter.states:
        reason = adapter.state_reasons.get(state) if isinstance(state, str) else None
        return Classification(
            UNSUPPORTED,
            f"{_task_reference(task)} on {task.host} used state (type {type(state).__name__}), which converg "
            f"does not support. Supported states are "
            f"{', '.join(sorted(adapter.states))}."
            + (f" {reason}" if reason else ""),
            availability_reason="unsupported_state",
        )

    if not adapter.supports(fields):
        return Classification(
            UNSUPPORTED,
            f"{_task_reference(task)} on {task.host} has an argument shape that converg "
            "cannot verify.",
            availability_reason=refusal_reason,
        )

    binding = bindings.get(adapter.category.name, platform)
    if binding is not None:
        for subject in adapter.subject_keys(task.host, fields):
            if not binding.covers(subject.cell):
                cell = ", ".join(f"{name} {value}" for name, value in subject.cell.dimensions)
                return Classification(
                    UNSUPPORTED,
                    f"{_task_reference(task)} on {task.host} uses platform {platform}, "
                    f"whose {adapter.category.name} binding has no read for cell "
                    f"{cell or 'without dimensions'}.",
                    availability_reason="no_reader_for_cell",
                )

            semantics = STATE_SEMANTICS.get(engine_state(adapter, state))
            if semantics and Polarity.ABSENT in (semantics.named, semantics.unnamed_subjects):
                names = {name for kind in adapter.category.kinds
                         for name in kind.reads + binding.kind_reads.get(kind.name, ())}
                for read in binding.reads:
                    if read.read_id in names and read.matches(subject.cell) and not read.enumerates:
                        cell = ", ".join(f"{name} {value}" for name, value in subject.cell.dimensions)
                        return Classification(
                            UNSUPPORTED,
                            f"converg cannot prove absence on {platform} in cell {cell or 'without dimensions'}: "
                            f"the read {read.read_id} does not enumerate the cell",
                            availability_reason="no_certified_enumeration",
                        )

    try:
        produced = adapter.to_assertions(task.host, fields, binding)
    except Exception:  # noqa: BLE001
        return Classification(
            UNSUPPORTED,
            f"{_task_reference(task)} on {task.host} could not be converted to "
            "verifiable intent.",
            availability_reason=refusal_reason,
        )
    if not produced:
        return Classification(
            UNSUPPORTED,
            f"{_task_reference(task)} on {task.host} is a supported action, but no "
            "verifiable intent was extracted.",
            availability_reason="no_subject_in_scope",
        )

    return Classification(
        SUPPORTED_CONFIG,
        f"{_task_reference(task)} on {task.host} produced verifiable configuration intent.",
    )


def _claims(adapter, path: str) -> bool:
    """Say whether an indexed leaf path is, or lies inside, a field the adapter claims."""
    generic = re.sub(r"\[\d+\]", "[]", path)
    return any(generic == claimed or generic.startswith((f"{claimed}.", f"{claimed}["))
               for claimed in adapter.claimed_fields)


def _contains_template(value: str) -> bool:
    return any(marker in value for marker in ("{{", "}}", "{%", "%}", "{#", "#}"))


def _task_reference(task: CapturedTask) -> str:
    if task.task_name:
        return f"task {task.sequence} {task.task_name!r} ({task.action})"
    return f"task {task.sequence} ({task.action})"


def _opaque_claims(adapter, paths=None) -> frozenset[str]:
    """Resolve container claims from the vendor spec without crossing secret options."""
    import importlib

    try:
        module = importlib.import_module(adapter.argspec_module)
        argument_spec = getattr(module, adapter.argspec_class).argument_spec
        opaque = set()
        for path in adapter.claimed_fields if paths is None else paths:
            options = argument_spec
            for part in path.split("."):
                definition = options.get(part.removesuffix("[]")) if isinstance(options, dict) else None
                if not isinstance(definition, dict) or definition.get("no_log"):
                    break
                options = definition.get("options")
            else:
                if definition.get("type") == "dict" and "options" not in definition:
                    opaque.add(path)
        return frozenset(opaque)
    except Exception:  # noqa: BLE001
        return frozenset()


def coverage_for(task: CapturedTask, result: Classification) -> list[dict]:
    """Account for the task and each captured leaf without retaining argument values."""
    adapter = adapters.for_action(task.action)
    fields = task.to_dict()["fields"]
    reason = None
    if result.klass in BLOCKING_CLASSES:
        disposition = "blocking"
    elif result.klass == SUPPORTED_CONFIG:
        disposition = "verified"
    elif result.klass == UNSUPPORTED:
        disposition = "unclaimed"
        reason = result.availability_reason
    else:
        disposition = "irrelevant"
    base = {"sequence": task.sequence, "device": task.host,
            "action": task.action if coverage.spellable_action(task.action) else None, "path": None,
            "disposition": disposition, "reason": reason}
    records = [base]
    diagnostics = _unclaimed_reasons(adapter, fields) if disposition in {"verified", "unclaimed"} else None
    leaf_reasons = diagnostics.leaf_reasons if diagnostics is not None else {}
    skipped = fields.get("checks_skip_reason")
    vaulted = frozenset(fields.get("vaulted_paths", ()))
    unspellable = False
    if base["action"] is None:
        return records
    paths = dict.fromkeys((*fields.get("leaf_paths", fields.get("shape", ())),
                           *fields.get("alias_conflicts", ())))
    opaque = _opaque_claims(adapter) if disposition == "verified" else frozenset()
    projected = getattr(adapter, "projected_path", None)
    for path in paths:
        if not coverage.spellable_path(path):
            # Retain the task identity without publishing an unspellable argument key.
            unspellable = True
            continue
        leaf = {**base, "path": path}
        generic = re.sub(r"\[\d+\]", "[]", path)
        if disposition == "verified" and generic not in adapter.claimed_fields and not (projected and projected(path)) and not any(
                generic.startswith((f"{claimed}.", f"{claimed}[")) for claimed in opaque):
            leaf.update(disposition="unclaimed", reason="no_admission_for_leaf")
        if path in leaf_reasons:
            leaf.update(disposition="unclaimed", reason=leaf_reasons[path])
        if path in vaulted and disposition in {"verified", "unclaimed"}:
            leaf.update(disposition="unclaimed", reason="vaulted_value")
        records.append(leaf)
    if unspellable and disposition == "verified":
        base.update(disposition="unclaimed", reason="no_admission_for_leaf")
    # A task skipped by `when` never renders its arguments and configures nothing, so the
    # written-leaf checks it could not run leave no gap.
    if skipped in {"non_mapping", "template"} and disposition != "irrelevant":
        skip_reason = f"written_leaf_and_alias_checks_skipped_{skipped}"
        if base["disposition"] == "unclaimed":
            base["reason"] = skip_reason
        else:
            records.insert(1, {**base, "disposition": "unclaimed", "reason": skip_reason})
    return records
