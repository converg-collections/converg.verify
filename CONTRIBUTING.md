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
from the [compatibility guide](https://github.com/converg-collections/converg.verify/blob/v0.1.1/docs/user/compatibility.md).

```sh
python3.13 -m venv .venv-dev
.venv-dev/bin/python -m pip install "ansible-core~=2.20.0" -r requirements-dev.txt
.venv-dev/bin/python -m pip install -r requirements-openshift.txt
.venv-dev/bin/ansible-galaxy collection install \
    -r tests/requirements/collections-floor.yml -p ~/.ansible/collections
mkdir -p .collections/ansible_collections/converg
ln -s "$PWD" .collections/ansible_collections/converg/verify
ln -s "$HOME/.ansible/collections/ansible_collections/kubernetes" .collections/ansible_collections/kubernetes
```

`collections-floor.yml` pins the lowest vendor collection versions converg is
tested with. `collections-newest.yml` installs the newest releases. The
`.collections` tree makes this checkout importable as `converg.verify`, which the
commands in [Extend converg](https://github.com/converg-collections/converg.verify/blob/v0.1.1/docs/contributors/extending.md) need. The tests create
the `converg/verify` link themselves if it is missing.

## Checks

Run these from the repository root. The suite has about 9,400 tests. Start with
the quick check while you work, and run the full check before you ask for review.
The times below were measured on an 8-core Linux machine with four pytest workers.

### Quick check

Lint, then run the tests of the files you changed:

```sh
.venv-dev/bin/ruff check .
.venv-dev/bin/python -m pytest -n 4 --dist loadfile tests/unit/test_check_dco.py
```

One test file takes 5 to 10 seconds, most of it starting the workers. The whole
unit folder takes about three minutes:

```sh
.venv-dev/bin/python -m pytest -n 4 --dist loadfile tests/unit
```

Most of the full check time is in `tests/integration`, which replays complete
Ansible runs. Add `-m "not slow"` there to leave out the longest replays.

To find every test your change can reach, let the selector read your diff:

```sh
.venv-dev/bin/python scripts/select_gates.py --base main
.venv-dev/bin/python scripts/select_gates.py --base main --run
```

The first command prints the test files and mutation tests your committed and
uncommitted changes reach, with the reason for each, in about 15 seconds. The
second also runs them. A change to a test, a script or a document reaches a few
files. A change under `plugins/` usually reaches most of the suite, because the
registries import every service; for those, run the full check.

### Full check

This is what CI runs for each supported ansible-core and Python pair:

```sh
.venv-dev/bin/ruff check .
.venv-dev/bin/python -m pytest -n 4 --dist loadfile tests/unit tests/integration tests/kit
.venv-dev/bin/python scripts/check_vendor_imports.py
./scripts/sanity.sh
```

The pytest step takes 21 to 30 minutes. `tests/kit` is named explicitly and is
not in the `testpaths` of `pyproject.toml`: run without workers, it would start the
full recorded-behavior comparison inside the suite. Under `-n 4` that test skips,
as it does in CI.

`check_vendor_imports.py` imports every vendor module converg reads through. It
catches a vendor collection that installs cleanly but cannot load with the
installed `ansible.netcommon`. `sanity.sh` builds the collection tarball, installs
it in a temporary path and runs `ansible-test sanity` against the installed copy.

The maintainers' shared build machine runs one heavy check at a time.
`scripts/sanity.sh`, `select_gates.py` and `kit_snapshot.py` therefore take the
lock `/tmp/converg-gate.lock` themselves, and a long run may first print that it is
waiting for it. On macOS, which has no `flock` command, `sanity.sh` prints a note and
runs without the lock. You never need to wrap a command in `flock` yourself.

CI runs the full supported matrix on main, on every pull request, on the weekly
schedule, and on manual dispatch. Other branch pushes run the oldest and newest
supported combinations. CI also checks for secrets and for known vulnerabilities
in the optional OpenShift Python dependencies, lints the roles and the Molecule
example with ansible-lint, lints the plugin and role documentation, and runs the
Galaxy importer check. On a pull request it also checks commit sign-offs and the
changelog fragment. A final job named `checks` passes only when every other job
passed. A separate required check named `text policy` runs on every pull request
and every push to main; see [Text policy](#text-policy). These checks do not
certify live device behavior.
[`.pre-commit-config.yaml`](https://github.com/converg-collections/converg.verify/blob/v0.1.1/.pre-commit-config.yaml) runs the fast ones before each
commit if you install pre-commit.

## When your change alters recorded behavior

A CI job named `recorded behavior` compares what the suite computes with a
committed reference in `tests/kit/reference/`. For every test case it records the
values converg produced: how each task was classified, the intent, the
obligations, the rows and the verdict, plus which fixtures the test read. A change
that alters any of these, on purpose or not, fails this job and names the case and
the field that differ.

Run the comparison yourself:

```sh
.venv-dev/bin/python scripts/kit_snapshot.py
```

It needs the environment CI uses for this job: Python 3.14.8, ansible-core 2.20.8
and the collections in `tests/requirements/collections-floor.yml`. Other versions
can record different invocation details. It runs the unit and integration suites
again and takes about as long as the full check.

To see one difference in detail, pass the case and field from the failure message:

```sh
.venv-dev/bin/python scripts/kit_snapshot.py --explain registry.json /platforms
```

If the difference is what your change intends, regenerate the reference and
commit the changed files under `tests/kit/reference/` in the same pull request:

```sh
.venv-dev/bin/python scripts/kit_snapshot.py --write
```

Review that diff as carefully as code: each changed field must follow from your
change. A new test adds new cases; a removed or renamed test removes cases. If you
cannot run the comparison, say so in the pull request, and a maintainer will
regenerate the reference after review.

`tests/kit/README.md` describes the recording format. Historical oracle sources
are archived with their original commit IDs and file hashes; see
[the source record](https://github.com/converg-collections/converg.verify/blob/v0.1.1/tests/kit/oracle/SOURCES.md). Intentional test identity changes
are listed in [`tests/kit/metadata-corrections.json`](https://github.com/converg-collections/converg.verify/blob/v0.1.1/tests/kit/metadata-corrections.json).
Each names one exact collection entry, and the comparison still fails any other
membership change.

## Mutation tests

A guard is a check in `plugins/` that stops converg from reporting more than its
evidence supports, such as "an empty scope cannot pass". A mutation test proves a
guard is tested: it replaces the guard's exact source text with a broken version,
runs one named test, and passes only if that test fails. The definitions are JSON
files in `tests/guard_proofs/`. Each entry has five fields: the guard name, the
file, the exact text to replace, the replacement, and the pytest node that must
fail.

Run the mutation tests your change reaches; the selector picks them from your diff:

```sh
.venv-dev/bin/python scripts/select_gates.py --base main --run
```

Or run one definition file directly:

```sh
.venv-dev/bin/python tests/guard_proofs/run.py tests/guard_proofs/scoped_pass.json
```

The runner restores every source file after each mutation and writes its logs
under `/tmp`. A missing or ambiguous anchor is reported as a failure. The unit test
`tests/unit/test_mutation_anchors.py` also checks on every CI run that each anchor
still matches exactly once.

When your change edits guarded source text, update the anchor in the matching
JSON entry. When you add a check that protects a verdict, add an entry that
breaks it and names the test that catches it.

## Extend converg

[Extend converg](https://github.com/converg-collections/converg.verify/blob/v0.1.1/docs/contributors/extending.md) explains how to add a field, a
resource module, a platform or a service: the adapters, categories, packs and
bindings, how to record a device capture, and the rule that every claim is
certified by a real capture. Regenerate the [supported modules
page](https://github.com/converg-collections/converg.verify/blob/v0.1.1/docs/user/supported-modules.md) after such a change:

```sh
.venv-dev/bin/python scripts/supported_modules.py
```

## What a change must include

- A test that fails without the change and passes with it.
- A new changelog fragment in `changelogs/fragments/`, ending in `.yml` or
  `.yaml`, unless the change is not visible to users. See the
  [fragment format](https://docs.ansible.com/projects/antsibull-changelog/changelogs/).
  Describe what changed for the user. The `changelog fragment` CI job fails a pull
  request that changes `plugins/`, `roles/` or `meta/` without adding a fragment;
  editing an existing fragment does not count. When users cannot see the change, a
  maintainer adds the `skip-changelog` label and runs the job again.
- An SPDX line, `# SPDX-License-Identifier: GPL-3.0-or-later`, near the top of each
  new Python, shell or workflow file under `plugins/`, `scripts/` and
  `.github/workflows/`. A unit test checks these trees. Every other file, including
  the role, metadata and Molecule YAML that ship in the collection, is covered by
  the repository's [LICENSE](LICENSE) and the `license` field in `galaxy.yml`, and
  needs no line.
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

## Text policy

A required check named `text policy` keeps a private list of terms out of the
files and the commit messages of every pull request and every push to main. The
list covers names of tools used privately, internal codenames, local paths and the
em dash character. The list is not in the repository, and the check never prints
the text it matched. It prints the file and line, or the commit and message line,
with the kind of term found. If a file path matches a private term, the check
uses a numbered label for that path. It identifies an unused exception by its
position in the policy, counting from one. Rewrite each flagged line. A maintainer
can explain a flag in the pull request.

## Sign off every commit (DCO)

converg uses the Developer Certificate of Origin (DCO), version 1.1. The DCO is
a short statement that you wrote the change, or otherwise have the right to
submit it under the project's open source license. The full text is in the
[`DCO`](DCO) file and at <https://developercertificate.org/>.

You agree to the DCO by adding this line to the end of every commit message:

```text
Signed-off-by: Your Name <your.email@example.org>
```

The name and email must match the commit author. `git commit -s` adds the line
for you from your `user.name` and `user.email` git settings. By signing off you
certify that:

- you created the change, or it is based on earlier work under a compatible
  open source license, or it was given to you by someone who certified the same;
- you have the right to submit it under GPL-3.0-or-later; and
- you understand that the contribution and your sign-off are public and are
  kept as part of the project's history.

The `DCO sign-off` CI job on each pull request lists every commit whose sign-off
is missing or does not match its author. It checks only the pull request's own
commits, and it leaves out merge commits, as common DCO checks do: a conflict fix
made inside a merge commit is not certified, so prefer rebasing on main to merging
main into your branch.

To fix the last commit, run `git commit --amend -s --no-edit`. To sign off every
commit on your branch, update your main branch, run `git rebase --signoff main`,
and force-push the branch. If you work from a fork, run `git fetch upstream` first
and use `git rebase --signoff upstream/main`. Commits by Dependabot are exempt,
because a bot cannot make the certification.
