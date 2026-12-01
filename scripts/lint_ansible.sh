#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Run ansible-lint on the roles and the Molecule example from a checkout.
# .ansible-lint sets offline, so ansible-lint does not install converg.verify itself.
# This script links the checkout into .collections, the tree the tests also use, and
# puts it first on ANSIBLE_COLLECTIONS_PATH so the roles and playbooks resolve it.
set -euo pipefail

repo_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
link="$repo_root/.collections/ansible_collections/converg/verify"
mkdir -p -- "$(dirname -- "$link")"
if [ ! -L "$link" ]; then
    ln -s -- "$repo_root" "$link"
elif [ "$(cd -- "$link" && pwd -P)" != "$repo_root" ]; then
    echo "lint_ansible.sh: $link does not point at this checkout" >&2
    exit 1
fi

cd -- "$repo_root"
ANSIBLE_COLLECTIONS_PATH="$repo_root/.collections:${ANSIBLE_COLLECTIONS_PATH:-$HOME/.ansible/collections}" \
    exec ansible-lint roles extensions/molecule "$@"
