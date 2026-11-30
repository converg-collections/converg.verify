# Contributing to converg

Use this guide to set up the development environment and prepare a reviewed change.

Everyone in project spaces follows the [Code of Conduct](CODE_OF_CONDUCT.md).

## Report a problem

Open an issue at <https://github.com/converg-collections/converg.verify/issues>. Include the
ansible-core version, the Python version, the versions of `ansible.netcommon`,
`cisco.ios` and `arista.eos`, the device platform and software version, and the
converg evidence file if you have one. Remove secrets and addresses you cannot
share.

For a large change, open an issue first so the approach can be agreed before
you write code.

## Set up

The tests and `scripts/sanity.sh` run Ansible from a virtual environment named
`.venv-dev` in the repository root. Use a supported ansible-core and Python pair
from the [compatibility guide](docs/compatibility.md).

```sh
python3.13 -m venv .venv-dev
.venv-dev/bin/python -m pip install "ansible-core~=2.20.0" -r requirements-dev.txt
.venv-dev/bin/python -m pip install -r requirements-openshift.txt
.venv-dev/bin/ansible-galaxy collection install \
    -r tests/requirements/collections-floor.yml -p ~/.ansible/collections
mkdir -p .collections/ansible_collections
ln -s "$HOME/.ansible/collections/ansible_collections/kubernetes" .collections/ansible_collections/kubernetes
```

`collections-floor.yml` pins the lowest vendor collection versions converg is
tested with. `collections-newest.yml` installs the newest releases.

## Checks

Run these from the repository root. CI runs the full supported matrix on main,
on every pull request, on the weekly schedule, and on manual dispatch. Other
branch pushes run the oldest and newest supported combinations.

```sh
.venv-dev/bin/ruff check .
flock /tmp/converg-gate.lock .venv-dev/bin/python -m pytest -n 4 --dist loadfile tests/unit tests/integration tests/kit
.venv-dev/bin/python scripts/check_vendor_imports.py
./scripts/sanity.sh
```

A separate job compares recorded behavior against the committed reference. It uses
Python 3.14.8, ansible-core 2.20.8 and the lowest supported collections, which
reproduce the reference. Other Ansible versions can expose different invocation
metadata. The compatibility matrix still tests every supported version. CI retains
full reference recordings, logs and metrics for 14 days, including failed attempts.

CI also checks for secrets and known vulnerabilities in the optional OpenShift
Python dependencies. These checks do not certify live device behavior.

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
compatibility guide and a changelog fragment together.

## Commits and pull requests

Use a conventional commit type such as `feat:`, `fix:`, `docs:`, `ci:` or
`chore:`. Say what the change does and why in two or three sentences.

By contributing you agree that your contribution is licensed under
GPL-3.0-or-later, the license of this project.

## Recorded test evidence

Historical oracle sources are archived with their original commit IDs and file
hashes. See [the source record](tests/kit/oracle/SOURCES.md). The reference comparison
keeps its original metadata and resolves the same baseline tree through a checked
history map. Use a full clone when explaining a reference difference.

Intentional test identity changes are listed separately in
[`tests/kit/metadata-corrections.json`](tests/kit/metadata-corrections.json).
Each change names one exact collection entry. The comparison restores that entry
and checks the original whole-list digest, so other membership changes still fail.
Raw recordings and the original reference remain unchanged.
