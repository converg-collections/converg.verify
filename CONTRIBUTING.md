# Contributing to converg

Thank you for helping. This file says how to set up, what to run before a pull
request, and what a change must include.

Everyone in project spaces follows the [Code of Conduct](CODE_OF_CONDUCT.md).

## Report a problem

Open an issue at <https://github.com/coverg/converg/issues>. Include the
ansible-core version, the Python version, the versions of `ansible.netcommon`,
`cisco.ios` and `arista.eos`, the device platform and software version, and the
converg evidence file if you have one. Remove secrets and addresses you cannot
share.

For a large change, open an issue first so the approach can be agreed before
you write code.

## Set up

The tests and `scripts/sanity.sh` run Ansible from a virtual environment named
`.venv-dev` in the repository root. Use a supported ansible-core and Python pair
from the [README](README.md#compatibility).

```sh
python3.13 -m venv .venv-dev
.venv-dev/bin/python -m pip install "ansible-core~=2.20.0" pytest pytest-xdist ruff
.venv-dev/bin/ansible-galaxy collection install \
    -r tests/requirements/collections-floor.yml -p ~/.ansible/collections
```

`collections-floor.yml` pins the lowest vendor collection versions converg is
tested with. `collections-newest.yml` installs the newest releases.

## Checks

Run these from the repository root. CI runs the same checks on every
supported ansible-core and Python pair for pushes to `main` and for pull
requests from forks. A push to any other branch runs them on the oldest and
the newest supported pair only, so run the full set locally when a change
could depend on the version.

```sh
.venv-dev/bin/ruff check .
.venv-dev/bin/python -m pytest tests/unit tests/integration
.venv-dev/bin/python -m pytest -n 6 --dist loadfile tests/unit tests/integration
.venv-dev/bin/python scripts/check_vendor_imports.py
./scripts/sanity.sh
```

`check_vendor_imports.py` imports every vendor module converg reads through.
It catches a vendor collection that installs cleanly but cannot load with the
installed `ansible.netcommon`.

`sanity.sh` builds the collection tarball, installs it in a temporary path and
runs `ansible-test sanity` against the installed copy.

## What a change must include

- A test that fails without the change and passes with it.
- A changelog fragment in `changelogs/fragments/`, unless the change is not
  visible to users. See the
  [fragment format](https://docs.ansible.com/projects/antsibull-changelog/changelogs/).
  Describe what changed for the user.
- An SPDX line, `GPL-3.0-or-later`, at the top of each new source file.
- A reason, after `#`, for every line added to a `tests/sanity/ignore-*.txt`
  file. Keep the ignore files for all supported ansible-core versions the same
  unless a version needs its own entry.

A change must never let converg report PASS on evidence it did not read.

## Supported versions

The supported ansible-core range is `requires_ansible` in `meta/runtime.yml`.
To change it, update `meta/runtime.yml`, the support window in
`scripts/ci_plan.py`, the `tests/sanity/ignore-*.txt` files, the
compatibility table in the README and a changelog fragment together.

## Commits and pull requests

Use a conventional commit type such as `feat:`, `fix:`, `docs:`, `ci:` or
`chore:`. Say what the change does and why in two or three sentences.

By contributing you agree that your contribution is licensed under
GPL-3.0-or-later, the license of this project.
