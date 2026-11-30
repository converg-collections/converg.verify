#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Run the full sanity gate against the installed collection tarball.
set -euo pipefail

# The lock keeps heavy test runs on one shared machine from running at the same time.
# Wrappers that already hold this lock pass the same marker to avoid taking it twice.
# The flock command is part of util-linux and is missing on macOS. Without it the
# gate runs unlocked; that is safe on a machine that runs one gate at a time.
if [[ "${CONVERG_GATE_LOCK_HELD:-}" != 1 ]]; then
    if command -v flock >/dev/null 2>&1; then
        exec flock /tmp/converg-gate.lock env CONVERG_GATE_LOCK_HELD=1 "$0" "$@"
    fi
    echo "sanity.sh: flock not found; running without the /tmp/converg-gate.lock lock" >&2
fi

repo_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
venv_bin="$repo_root/.venv-dev/bin"
python_version=$("$venv_bin/python" -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")')
work_dir=$(mktemp -d "${TMPDIR:-/tmp}/converg-sanity.XXXXXX")
trap 'rm -rf -- "$work_dir"' EXIT

export ANSIBLE_COLLECTIONS_PATH="$work_dir/collections"
"$venv_bin/ansible-galaxy" collection build "$repo_root" --output-path "$work_dir"
"$venv_bin/ansible-galaxy" collection install "$work_dir"/converg-verify-*.tar.gz \
    --collections-path "$ANSIBLE_COLLECTIONS_PATH" --no-deps

# ansible-test resolves symlinks, so the pytest collection link cannot be used here.
cd -- "$ANSIBLE_COLLECTIONS_PATH/ansible_collections/converg/verify"
"$venv_bin/ansible-test" sanity --requirements --python "$python_version" \
    --python-interpreter "$venv_bin/python" --color no
