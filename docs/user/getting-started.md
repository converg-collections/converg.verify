# Install converg

Build and install version 0.1.1 from the Git tag.
Use a supported [Ansible and Python combination](compatibility.md).

```sh
git clone --branch v0.1.1 https://github.com/converg-collections/converg.verify.git
cd converg.verify
python3.13 -m venv .venv-dev
.venv-dev/bin/python -m pip install "ansible-core~=2.20.0"
.venv-dev/bin/ansible-galaxy collection install \
    -r tests/requirements/collections-floor.yml
mkdir -p .build
.venv-dev/bin/ansible-galaxy collection build --output-path .build
.venv-dev/bin/ansible-galaxy collection install .build/converg-verify-0.1.1.tar.gz --force
```

**The 0.1.0 Molecule examples can delete existing configuration.**
An upgrade leaves copied playbooks in place. Keep the old working directory
and its evidence. Copy the new `extensions` directory to a fresh directory.
Use the [updated examples](../../extensions/molecule/README.md) on disposable
devices only.

Follow [Verify a network change](../docsite/rst/guide_verify.rst) to enable capture,
create an inventory, make a change, and run verification. Keep the final
`localhost` play in the job's inventory limit.

## Use with AAP

Install the collection and its platform dependencies in the Ansible Automation
Platform (AAP) execution environment that runs the change. Enable the callback
before that job begins. Retain the run directory, evidence file, and evidence
line from the job output. An execution environment may be temporary, so arrange
artifact retention before relying on later evidence checks.

Use the evidence line from a trusted record such as retained AAP job events.
The [guide](../docsite/rst/guide_verify.rst) explains verification modes, storage,
and evidence checks. A successful job exit alone does not prove Converg ran.

## OpenShift reader

The optional OpenShift API reader also needs the packages in
[`requirements-openshift.txt`](../../requirements-openshift.txt). Install them in
the same environment as Ansible. [OpenShift reader setup](openshift-reader.md)
shows how to create the read-only cluster credentials and declare them on the
inventory host. The [coverage page](coverage.md) states the remaining cluster and
provider validation limits.
