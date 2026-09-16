# SPDX-License-Identifier: GPL-3.0-or-later
"""Put every captured task into exactly one fail-closed class.

A task on a network host is accepted only when converg can prove what kind of
task it was and, for a supported configuration action, can derive at least one
piece of verifiable intent. Unknown actions and ambiguous records fail closed.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from ansible_collections.converg.verify.plugins.plugin_utils import adapters
from ansible_collections.converg.verify.plugins.plugin_utils.records import CapturedTask

SUPPORTED_CONFIG = "supported_config"
READ_ONLY = "read_only"
CONVERG_INTERNAL = "converg_internal"
STRUCTURAL = "structural"
SKIPPED = "skipped"
OUT_OF_SCOPE = "out_of_scope"
AUTOMATION_FAILED = "automation_failed"
UNSUPPORTED = "unsupported"

ALL_CLASSES = frozenset(
    {
        SUPPORTED_CONFIG,
        READ_ONLY,
        CONVERG_INTERNAL,
        STRUCTURAL,
        SKIPPED,
        OUT_OF_SCOPE,
        AUTOMATION_FAILED,
        UNSUPPORTED,
    }
)

READ_ONLY_ACTIONS = frozenset(
    {
        "ansible.builtin.debug",
        "ansible.builtin.assert",
        "ansible.builtin.pause",
        "ansible.builtin.wait_for",
        "ansible.builtin.gather_facts",
        "ansible.builtin.setup",
        "cisco.ios.ios_facts",
        "arista.eos.eos_facts",
    }
)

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

_PLATFORM_ALIASES = {
    "cisco.ios.ios": "cisco.ios.ios",
    "ios": "cisco.ios.ios",
    "arista.eos.eos": "arista.eos.eos",
    "eos": "arista.eos.eos",
}

_ACTION_PLATFORMS = {
    "cisco.ios.ios_bgp_global": "cisco.ios.ios",
    "cisco.ios.ios_facts": "cisco.ios.ios",
    "arista.eos.eos_bgp_global": "arista.eos.eos",
    "arista.eos.eos_facts": "arista.eos.eos",
}


@dataclass(frozen=True)
class Classification:
    klass: str
    reason: str = ""


def canonical_platform(platform: str) -> str | None:
    """Return the supported full platform name for a full or short spelling."""
    return _PLATFORM_ALIASES.get(str(platform).strip())


def classify(task: CapturedTask, network_hosts: dict[str, str]) -> Classification:
    """Classify one captured task using its already resolved effective host."""
    action = task.action

    if _contains_template(task.host):
        return Classification(
            UNSUPPORTED,
            f"{_task_reference(task)} has unresolved effective host {task.host!r}. "
            "converg cannot tell which device the task targeted.",
        )

    if action.startswith(CONVERG_PREFIX):
        return Classification(CONVERG_INTERNAL)

    if task.skipped:
        return Classification(SKIPPED)

    if task.host not in network_hosts:
        return Classification(OUT_OF_SCOPE)

    declared_platform = str(network_hosts[task.host]).strip()
    platform = canonical_platform(declared_platform)
    if platform is None:
        return Classification(
            UNSUPPORTED,
            f"{_task_reference(task)} targets network host {task.host}, which declares "
            f"unsupported platform {declared_platform!r}. converg cannot select a pack "
            "for that host.",
        )

    if task.unreachable:
        return Classification(
            AUTOMATION_FAILED,
            f"{_task_reference(task)} was unreachable on {task.host}. converg cannot know "
            "what happened on that device.",
        )

    if task.failed:
        ignored = (
            " ignore_errors hid the failure from Ansible's summary."
            if task.ignored
            else ""
        )
        return Classification(
            AUTOMATION_FAILED,
            f"{_task_reference(task)} failed on {task.host}.{ignored}",
        )

    if action in STRUCTURAL_ACTIONS:
        return Classification(STRUCTURAL)

    expected_platform = _ACTION_PLATFORMS.get(action)
    if expected_platform is not None and expected_platform != platform:
        return Classification(
            UNSUPPORTED,
            f"{_task_reference(task)} is for {expected_platform}, but effective host "
            f"{task.host} declares {platform}.",
        )

    if action in READ_ONLY_ACTIONS:
        return Classification(READ_ONLY)

    adapter = adapters.for_action(action)
    if adapter is None:
        return Classification(
            UNSUPPORTED,
            f"converg does not understand {_task_reference(task)} on network host "
            f"{task.host}. It cannot tell whether that task changed the device.",
        )

    if not task.args_available:
        return Classification(
            UNSUPPORTED,
            f"the arguments of {_task_reference(task)} on {task.host} were hidden by "
            "no_log, so converg cannot derive what it intended.",
        )

    fields = task.to_dict()["fields"]
    unsupported_paths = _unsupported_paths(adapter, fields)
    if unsupported_paths:
        return Classification(
            UNSUPPORTED,
            f"{_task_reference(task)} on {task.host} set unsupported argument path(s): "
            f"{', '.join(unsupported_paths)}.",
        )

    state = fields.get("state")
    if state not in adapters.SUPPORTED_STATES:
        return Classification(
            UNSUPPORTED,
            f"{_task_reference(task)} on {task.host} used state {state!r}, which converg "
            f"does not support. Supported states are "
            f"{', '.join(sorted(adapters.SUPPORTED_STATES))}.",
        )

    if not adapter.supports(fields):
        return Classification(
            UNSUPPORTED,
            f"{_task_reference(task)} on {task.host} has an argument shape that converg "
            "cannot verify.",
        )

    try:
        produced = adapter.to_intent(task.host, fields)
    except Exception:  # noqa: BLE001
        return Classification(
            UNSUPPORTED,
            f"{_task_reference(task)} on {task.host} could not be converted to "
            "verifiable intent.",
        )
    if not produced:
        return Classification(
            UNSUPPORTED,
            f"{_task_reference(task)} on {task.host} is a supported action, but no "
            "verifiable intent was extracted.",
        )

    return Classification(SUPPORTED_CONFIG)


def _contains_template(value: str) -> bool:
    return any(marker in value for marker in ("{{", "}}", "{%", "%}", "{#", "#}"))


def _task_reference(task: CapturedTask) -> str:
    if task.task_name:
        return f"task {task.sequence} {task.task_name!r} ({task.action})"
    return f"task {task.sequence} ({task.action})"


def _unsupported_paths(adapter: Any, fields: Any) -> tuple[str, ...]:
    shape = fields.get("shape")
    if not isinstance(shape, (list, tuple, set, frozenset)):
        return ()
    claimed = set(adapter.claimed_fields)
    return tuple(sorted(str(path) for path in shape if path not in claimed))
