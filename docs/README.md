# converg documentation

Pick the section for what you want to do.

## Use converg

- [Install the development collection](user/getting-started.md)
- [Verify a network change](docsite/rst/guide_verify.rst): the complete guide, from
  enabling the capture callback to checking the evidence after the run
- [Coverage and validation](user/coverage.md): what this build verifies and what has
  live proof
- [Known limits](user/known-limits.md): the cases converg cannot prove yet, and what
  to do
- [Compatibility](user/compatibility.md): supported Ansible, Python and vendor
  collection versions
- [OpenShift reader setup](user/openshift-reader.md)
- [Molecule examples](../extensions/molecule/README.md)
- [Roadmap](user/roadmap.md) and [license](user/licensing.md)

## Understand the design

- [Design](design/design.md): what converg is, what it never does, the architecture
  and the threat model
- [Reference](design/reference/README.md): the intent contract, scoped PASS, preservation,
  age witnesses and their mutation tests
- [Verification theory](design/theory/verification-theory.md): what a read after a
  change can and cannot prove
- [Live validation records](design/proof/live-proof-2026-09-18.md) and the
  [record template](design/proof/live-proof-TEMPLATE.md)

## Contribute

- [CONTRIBUTING.md](../CONTRIBUTING.md): setup, checks, sign-off and review
- [Extend converg](contributors/extending.md): add a field, a module or a platform
- [Live lab](../lab/README.md): a containerlab topology for live tests
