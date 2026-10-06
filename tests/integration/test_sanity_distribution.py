"""Check the sanity policy in the collection tarball consumed downstream."""

import subprocess
import sys
import tarfile
from pathlib import Path


def test_tarball_ships_sanity_policy_without_development_files(tmp_path):
    repo = Path(__file__).resolve().parents[2]
    result = subprocess.run(
        [
            sys.executable, "-m", "ansible.cli.galaxy", "collection", "build",
            str(repo), "--output-path", str(tmp_path),
        ],
        capture_output=True, text=True, timeout=60, check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    archives = list(tmp_path.glob("converg-verify-*.tar.gz"))
    assert len(archives) == 1
    policy = "tests/sanity/ignore-2.20.txt"
    with tarfile.open(archives[0]) as archive:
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
