# SPDX-License-Identifier: GPL-3.0-or-later
"""Check the installed Galaxy package with recorded IOS observations."""
import json
import re
import subprocess
from urllib.parse import unquote, urlsplit

import pytest
from ansible_collections.converg.verify.plugins.plugin_utils import spool
from test_persistent_replay_integration import (
    ANSIBLE_PLAYBOOK,
    CAPTURES,
    PLATFORMS,
    REPO,
    _replay,
    copy_detail,
    run_playbook,
)


@pytest.fixture(scope="module")
def installed(tmp_path_factory):
    root = tmp_path_factory.mktemp("installed-release")
    galaxy = REPO / ".venv-dev/bin/ansible-galaxy"
    subprocess.run([galaxy, "collection", "build", REPO, "--output-path", root], check=True)
    archive, = root.glob("converg-verify-*.tar.gz")
    subprocess.run([galaxy, "collection", "install", archive, "--force", "--no-deps", "-p", root / "collections"], check=True)
    package = root / "collections/ansible_collections/converg/verify"
    assert (package / "MANIFEST.json").is_file()
    return package


def test_installed_markdown_links(installed):
    version = json.loads((installed / "MANIFEST.json").read_text())["collection_info"]["version"]
    project = "https://github.com/converg-collections/converg.verify/blob/"
    for document in installed.rglob("*.md"):
        text = re.sub(r"^```.*?^```", "", document.read_text(), flags=re.MULTILINE | re.DOTALL)
        for target in re.findall(r"\]\(([^\s)]+)\)", text):
            url = urlsplit(target)
            prefix = project + "v" + version + "/"
            if target.startswith(project):
                assert target.startswith(prefix), (document.name, target)
                assert (REPO / unquote(target.removeprefix(prefix).split("#")[0])).is_file(), target
            if url.path and not url.scheme and not url.netloc:
                assert (document.parent / unquote(url.path)).exists(), (document.name, target)


def test_installed_upgrade_and_router_limits(installed):
    readme = (installed / "README.md").read_text()
    assert "0.1.0 Molecule examples can delete existing configuration" in readme
    assert "fresh directory" in readme
    assert "external router" in readme
    assert "external router" in (installed / "docs/docsite/rst/guide_verify.rst").read_text()
    for name in ("coverage", "known-limits", "openshift-reader"):
        text = (REPO / f"docs/user/{name}.md").read_text()
        assert "external router" in text and "cluster only" in text


@pytest.fixture()
def replay(tmp_path, installed):
    yield from _replay(tmp_path, direct_execution=False, collection_root=installed)


@pytest.mark.parametrize(("requested", "observed", "status"), [
    ("1", "1.10", "FAIL"), ("1", "65546", "FAIL"),
    ("1.10", "1.10", "PASS"), ("1.10", "65546", "PASS"),
])
def test_ios_local_as_verdict_and_evidence(replay, requested, observed, status):
    settings = PLATFORMS["ios"]
    captures = replay.root / "asn-captures"
    captures.mkdir()
    copy_detail(captures, settings["peer"])
    original = (CAPTURES / settings["fixture"]).read_text()
    assert original.count("local AS number 65001") == 1
    (captures / settings["fixture"]).write_text(original.replace("local AS number 65001", f"local AS number {observed}"))

    def request_as(playbook, _root):
        playbook[0]["tasks"][0][settings["module"]]["config"]["as_number"] = requested

    run = run_playbook(replay, transform=request_as, environment_update={"CONVERG_TEST_FIXTURE_DIR": str(captures)})
    result = json.loads((run.root / "published.json").read_text())
    assert result["status"] == status, result["summary"]
    assert "OpenShift route checks" not in result["summary"]
    assert (run.process.returncode == 0) == (status == "PASS")
    if status == "FAIL":
        assert "STATE_MISMATCH" in result["failure_codes"]
    evidence = run.root / "evidence" / result["artifact"]["filename"]
    assert json.loads(evidence.read_text())["result"]["status"] == status
    assert spool.recompute_witness(run.run, evidence)["head"] == spool.parse_evidence_line(run.output)["head"]

    head = spool.parse_evidence_line(run.output)["head"]
    checker = run.root / "check.json"
    checker.write_text(json.dumps([{
        "hosts": "localhost", "gather_facts": False,
        "tasks": [
            {"converg.verify.check_evidence": {
                "head": head, "run_dir": str(run.run), "evidence": str(evidence), "require": "MATCH",
            }, "register": "receipt"},
            {"ansible.builtin.assert": {"that": [
                "receipt.converg_check == 'MATCH'", f"receipt.converg_status == '{status}'",
            ]}},
        ],
    }]))
    check = subprocess.run([ANSIBLE_PLAYBOOK, "-i", run.root / "inventory.yml", checker],
                           env=replay.environment, cwd=run.root, check=False, capture_output=True, text=True, timeout=120)
    assert check.returncode == 0, check.stdout + check.stderr
