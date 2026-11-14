from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

import ansible.release
import pytest

REPO = Path(__file__).resolve().parents[2]
ANSIBLE_PLAYBOOK = REPO / ".venv-dev" / "bin" / "ansible-playbook"
CORE = tuple(int(part) for part in ansible.release.__version__.split(".")[:2])

PLAYBOOK = """\
---
- name: Exercise capture callback
  hosts: localhost
  gather_facts: false
  vars:
    ansible_connection: local
  tasks:
    - name: Create first file
      ansible.builtin.file:
        path: "{{ capture_target }}/first"
        state: touch

    - name: Create hidden file
      no_log: true
      ansible.builtin.file:
        path: "{{ capture_target }}/hidden"
        state: touch

    - name: Create final directory
      ansible.builtin.file:
        path: "{{ capture_target }}/final"
        state: directory
"""


def _run_playbook(playbook: Path | list[Path], spool_dir: Path, *, check: bool = False,
                  environment_update: dict[str, str] | None = None):
    if not ANSIBLE_PLAYBOOK.is_file():
        pytest.skip(f"ansible-playbook is not available at {ANSIBLE_PLAYBOOK}")

    environment = dict(os.environ)
    environment.update(
        {
            "ANSIBLE_COLLECTIONS_PATH": str(REPO / ".collections"),
            "ANSIBLE_CALLBACKS_ENABLED": "converg.verify.capture",
            "ANSIBLE_NOCOLOR": "True",
            "ANSIBLE_RETRY_FILES_ENABLED": "False",
            "CONVERG_CAPTURE_DIR": str(spool_dir),
        }
    )
    environment.pop("CONVERG_CAPTURE_PLAYBOOKS", None)
    environment.update(environment_update or {})
    playbooks = [playbook] if isinstance(playbook, Path) else playbook
    command = [
        str(ANSIBLE_PLAYBOOK),
        "-i",
        "localhost,",
        *(str(path) for path in playbooks),
        "-e",
        f"capture_target={playbooks[0].parent / 'target'}",
    ]
    if check:
        command.append("--check")
    return subprocess.run(
        command,
        cwd=REPO,
        env=environment,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )


def _read_capture(spool_dir: Path) -> list[dict]:
    runs = [path for path in spool_dir.iterdir() if path.is_dir()]
    assert len(runs) == 1
    return [
        json.loads(line)
        for line in (runs[0] / "tasks.jsonl").read_text(encoding="utf-8").splitlines()
    ]


def test_real_ansible_run_records_check_mode_no_log_and_order(tmp_path):
    playbook = tmp_path / "capture.yml"
    playbook.write_text(PLAYBOOK, encoding="utf-8")
    (tmp_path / "target").mkdir()

    normal_spool = tmp_path / "normal-spool"
    normal = _run_playbook(playbook, normal_spool)
    assert normal.returncode == 0, normal.stdout + normal.stderr
    normal_records = _read_capture(normal_spool)

    assert [record["task_name"] for record in normal_records] == [
        "Create first file",
        "Create hidden file",
        "Create final directory",
    ]
    assert [record["sequence"] for record in normal_records] == [1, 2, 3]
    assert all(record["check_mode"] is False for record in normal_records)
    for record in normal_records:
        assert record["start_status"] == "paired"
        assert record["started_monotonic"] < record["ended_monotonic"]
        assert record["started_at"].endswith("Z")
        assert record["ended_at"] == record["timestamp"]
    assert normal_records[0]["host"] == "localhost"
    if CORE < (2, 21):
        assert normal_records[0]["args_available"] is True
        assert {"path", "state"}.issubset(normal_records[0]["arg_keys"])
    else:
        # 2.21 returns no invocation, and converg rebuilds arguments only for actions
        # with an adapter, whose argument spec it knows. No decision reads these names.
        assert normal_records[0]["args_available"] is False
        assert normal_records[0]["arg_keys"] == []
    assert normal_records[1]["args_available"] is False
    assert normal_records[1]["arg_keys"] == []
    assert normal_records[1]["fields"] == {}

    check_spool = tmp_path / "check-spool"
    checked = _run_playbook(playbook, check_spool, check=True)
    assert checked.returncode == 0, checked.stdout + checked.stderr
    check_records = _read_capture(check_spool)

    assert [record["task_name"] for record in check_records] == [
        "Create first file",
        "Create hidden file",
        "Create final directory",
    ]
    assert [record["sequence"] for record in check_records] == [1, 2, 3]
    assert all(record["check_mode"] is True for record in check_records)


def test_real_multi_playbook_invocation_uses_one_run(tmp_path):
    first = tmp_path / "first.yml"
    second = tmp_path / "second.yml"
    first.write_text(
        """\
---
- name: First playbook
  hosts: localhost
  gather_facts: false
  tasks:
    - name: First captured task
      ansible.builtin.debug:
        msg: first
""",
        encoding="utf-8",
    )
    second.write_text(
        """\
---
- name: Second playbook
  hosts: localhost
  gather_facts: false
  tasks:
    - name: Second captured task
      ansible.builtin.debug:
        msg: second
""",
        encoding="utf-8",
    )
    spool_dir = tmp_path / "multi-spool"

    result = _run_playbook([first, second], spool_dir)

    assert result.returncode == 0, result.stdout + result.stderr
    records = _read_capture(spool_dir)
    assert [record["task_name"] for record in records] == [
        "First captured task",
        "Second captured task",
    ]
    assert [record["sequence"] for record in records] == [1, 2]
    runs = list(spool_dir.iterdir())
    assert len(runs) == 1
    marker = json.loads((runs[0] / "missing_verdict.json").read_text())
    assert marker["task_count"] == 2
    assert (result.stdout + result.stderr).count("converg captured tasks but never reached") == 1


def test_real_loop_items_inherit_one_task_start(tmp_path):
    playbook = tmp_path / "loop.yml"
    playbook.write_text(
        "- hosts: localhost\n"
        "  gather_facts: false\n"
        "  tasks:\n"
        "    - name: Looped task\n"
        "      ansible.builtin.debug:\n"
        "        msg: '{{ item }}'\n"
        "      loop: [one, two]\n",
        encoding="utf-8",
    )
    spool_dir = tmp_path / "loop-spool"
    result = _run_playbook(playbook, spool_dir)
    assert result.returncode == 0, result.stdout + result.stderr
    records = _read_capture(spool_dir)
    assert len(records) == 2
    assert all(record["start_status"] == "paired" for record in records)
    assert records[0]["started_monotonic"] == records[1]["started_monotonic"]
    assert records[0]["started_at"] == records[1]["started_at"]
    assert all(record["started_monotonic"] <= record["ended_monotonic"] for record in records)


def _debug_playbook(path: Path, name: str) -> Path:
    path.write_text(
        "---\n"
        f"- name: Play in {path.name}\n"
        "  hosts: localhost\n"
        "  gather_facts: false\n"
        "  tasks:\n"
        f"    - name: {name}\n"
        "      ansible.builtin.debug:\n"
        f"        msg: {name}\n",
        encoding="utf-8",
    )
    return path


SCOPE = {"CONVERG_CAPTURE_PLAYBOOKS": "converge.yml"}


def test_scope_captures_everything_a_named_playbook_imports(tmp_path):
    change = _debug_playbook(tmp_path / "change.yml", "Imported change task")
    with change.open("a", encoding="utf-8") as handle:
        handle.write("    - name: Second imported task\n      ansible.builtin.debug:\n        msg: two\n")
    converge = tmp_path / "converge.yml"
    converge.write_text("---\n- name: Import the change\n  ansible.builtin.import_playbook: change.yml\n",
                        encoding="utf-8")
    spool_dir = tmp_path / "spool"

    result = _run_playbook(converge, spool_dir, environment_update=SCOPE)

    assert result.returncode == 0, result.stdout + result.stderr
    records = _read_capture(spool_dir)
    assert [record["task_name"] for record in records] == ["Imported change task", "Second imported task"]
    run = next(spool_dir.iterdir())
    scope = json.loads((run / "run.json").read_text())["capture_scope"]
    assert scope == {"playbooks": ["converge.yml"], "opened_by": "converge.yml", "skipped_before_open": []}


def test_scope_skips_a_playbook_it_does_not_name_with_one_notice(tmp_path):
    prepare = _debug_playbook(tmp_path / "prepare.yml", "Prepare task")
    spool_dir = tmp_path / "spool"

    result = _run_playbook(prepare, spool_dir, environment_update=SCOPE)

    assert result.returncode == 0, result.stdout + result.stderr
    assert not spool_dir.exists()
    notice = ("converg: prepare.yml ran outside the capture scope "
              "(CONVERG_CAPTURE_PLAYBOOKS=converge.yml); its tasks were not verified.")
    assert result.stdout.count(notice) == 1, result.stdout
    assert "never reached a verdict" not in result.stdout + result.stderr
    assert "converg capture failed" not in result.stdout + result.stderr


def test_scope_naming_the_second_file_records_the_first_as_skipped(tmp_path):
    first = _debug_playbook(tmp_path / "first.yml", "First task")
    second = _debug_playbook(tmp_path / "second.yml", "Second task")
    spool_dir = tmp_path / "spool"

    result = _run_playbook([first, second], spool_dir,
                           environment_update={"CONVERG_CAPTURE_PLAYBOOKS": "second.yml"})

    assert result.returncode == 0, result.stdout + result.stderr
    records = _read_capture(spool_dir)
    assert [record["task_name"] for record in records] == ["Second task"]
    run = next(spool_dir.iterdir())
    document = json.loads((run / "run.json").read_text())
    assert document["capture_scope"] == {
        "playbooks": ["second.yml"], "opened_by": "second.yml", "skipped_before_open": ["first.yml"]}


VENDOR_COLLECTIONS = Path.home() / ".ansible" / "collections"
SHORT_NAMES = """\
---
- name: Debug spellings
  hosts: localhost
  gather_facts: false
  vars:
    ansible_connection: local
  tasks:
    - name: Short debug
      debug:
        msg: short
    - name: Legacy debug
      ansible.legacy.debug:
        msg: legacy
    - name: Builtin debug
      ansible.builtin.debug:
        msg: builtin
    - name: Local module with a vendor short name
      ios_bgp_global: {}
"""
VENDOR_SHORT_NAME = """\
- name: Vendor short name
  hosts: localhost
  gather_facts: false
  collections: [cisco.ios]
  vars:
    ansible_connection: local
  tasks:
    - name: Short vendor module
      ios_vrf_global:
        config:
          vrfs:
            - name: blue
        state: merged
      ignore_errors: true
"""
LOCAL_MODULE = """\
#!/usr/bin/python
from ansible.module_utils.basic import AnsibleModule

AnsibleModule(argument_spec={}).exit_json(changed=False)
"""


def test_real_run_records_the_module_ansible_resolved(tmp_path):
    playbook = tmp_path / "names.yml"
    playbook.write_text(SHORT_NAMES, encoding="utf-8")
    (tmp_path / "library").mkdir()
    (tmp_path / "library" / "ios_bgp_global.py").write_text(LOCAL_MODULE, encoding="utf-8")
    spool_dir = tmp_path / "spool"

    result = _run_playbook(playbook, spool_dir)

    assert result.returncode == 0, result.stdout + result.stderr
    records = _read_capture(spool_dir)
    assert [record["action"] for record in records] == [
        "ansible.builtin.debug", "ansible.builtin.debug", "ansible.builtin.debug",
        "ansible.legacy.ios_bgp_global"]
    assert [record["resolved_action"] for record in records[:3]] == ["ansible.builtin.debug"] * 3
    assert records[3]["fields"] == {}


def test_real_run_records_a_vendor_short_name_as_its_module(tmp_path):
    if not (VENDOR_COLLECTIONS / "ansible_collections" / "cisco" / "ios").is_dir():
        pytest.skip(f"cisco.ios is not installed under {VENDOR_COLLECTIONS}")
    playbook = tmp_path / "vendor.yml"
    playbook.write_text(VENDOR_SHORT_NAME, encoding="utf-8")
    spool_dir = tmp_path / "spool"
    search = os.pathsep.join([str(REPO / ".collections"), str(VENDOR_COLLECTIONS)])

    result = _run_playbook(playbook, spool_dir, environment_update={"ANSIBLE_COLLECTIONS_PATH": search})

    assert result.returncode == 0, result.stdout + result.stderr
    [record] = _read_capture(spool_dir)
    assert "Connection type local is not valid" in result.stdout + result.stderr
    assert record["failed"] is True and record["ignored"] is True
    assert record["action"] == "cisco.ios.ios_vrf_global"
    assert record["resolved_action"] == "cisco.ios.ios_vrf_global"
