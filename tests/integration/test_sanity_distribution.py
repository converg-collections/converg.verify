"""Check the sanity policy in the collection tarball consumed downstream."""

import shutil
import subprocess
import sys
import tarfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
SCENARIOS = ("bgp-neighbor", "bgp-hidden-failure", "vrf-ios-xe", "vrf-eos")
RUN_OUTPUT = (".converg", "converg-artifacts", "ansible-job.log")


def _build(source, output):
    result = subprocess.run(
        [
            sys.executable, "-m", "ansible.cli.galaxy", "collection", "build",
            str(source), "--output-path", str(output),
        ],
        capture_output=True, text=True, timeout=60, check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    archives = list(output.glob("converg-verify-*.tar.gz"))
    assert len(archives) == 1
    return archives[0]


def test_tarball_ships_sanity_policy_without_development_files(tmp_path):
    repo = REPO
    archive_path = _build(repo, tmp_path)
    policy = "tests/sanity/ignore-2.20.txt"
    with tarfile.open(archive_path) as archive:
        names = set(archive.getnames())
        assert policy in names, "downstream sanity must receive the reviewed ignore policy"
        assert archive.extractfile(policy).read() == (repo / policy).read_bytes()
        excluded = (
            "tests/unit", "tests/integration", "tests/guard_proofs", "tests/conftest.py",
            "scripts", "lab", ".collections", ".venv-dev", ".build", ".work", ".converg",
        )
        assert not any(
            name == root or name.startswith(f"{root}/") for name in names for root in excluded
        ), "development files must stay out of the collection tarball"
        docs = sorted(name for name in names if name == "docs" or name.startswith("docs/"))
        assert "docs/docsite/rst/guide_verify.rst" in docs, "the user guide must ship"
        assert all(
            name in ("docs", "docs/docsite") or name.startswith("docs/docsite/") for name in docs
        ), f"only docs/docsite may ship from docs: {docs}"
        examples = ["extensions/molecule/README.md", "extensions/molecule/shared/verify.yml",
                    "extensions/molecule/vrf-ios-xe/inventory.yml", "extensions/molecule/vrf-eos/inventory.yml"]
        examples += [f"extensions/molecule/{scenario}/molecule.yml" for scenario in SCENARIOS]
        examples += [f"extensions/molecule/vrf-one-device/{name}.yml"
                     for name in ("converge", "prepare", "cleanup", "tasks/ios", "tasks/eos")]
        for example in examples:
            assert example in names, f"the Molecule example must ship: {example}"


def test_tarball_leaves_out_what_a_molecule_run_writes(tmp_path):
    """A tarball built after running the example must not ship its spools, evidence or job log."""
    tree = tmp_path / "tree"
    shutil.copytree(REPO, tree, symlinks=True, ignore=shutil.ignore_patterns(
        ".git", ".venv*", ".collections", ".work", ".build", "__pycache__", ".pytest_cache",
        ".ruff_cache", ".mypy_cache", *RUN_OUTPUT,
    ))
    run_id = "0123456789abcdef0123456789abcdef"
    for scenario in SCENARIOS:
        directory = tree / "extensions" / "molecule" / scenario
        (directory / ".converg" / run_id).mkdir(parents=True)
        (directory / ".converg" / run_id / "run.json").write_text("{}\n")
        (directory / "converg-artifacts").mkdir()
        (directory / "converg-artifacts" / f"converg-{run_id}.json").write_text("{}\n")
        (directory / "ansible-job.log").write_text(f"converg evidence: run {run_id}\n")
    output = tmp_path / "output"
    output.mkdir()
    with tarfile.open(_build(tree, output)) as archive:
        names = set(archive.getnames())
    leaked = sorted(name for name in names if any(part in RUN_OUTPUT for part in Path(name).parts))
    assert not leaked, f"run output from the Molecule example must stay out of the tarball: {leaked}"
    kept = ["extensions/molecule/README.md"]
    kept += [f"extensions/molecule/{scenario}/molecule.yml" for scenario in SCENARIOS]
    for example in kept:
        assert example in names, f"the Molecule example must ship: {example}"
