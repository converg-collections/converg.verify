# Converg

[![CI](https://github.com/converg-collections/converg.verify/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/converg-collections/converg.verify/actions/workflows/ci.yml)
[![License: GPL v3 or later](https://img.shields.io/badge/license-GPL--3.0--or--later-blue)](LICENSE)
[![Status: development](https://img.shields.io/badge/status-in%20development-yellow)](docs/user/coverage.md)

**Verify network changes from the Ansible tasks that ran.**

Converg is the `converg.verify` Ansible collection. It captures executed tasks,
derives their intended state, reads the affected devices, and reports a scoped
PASS or FAIL with evidence. You do not write a separate verification specification.

**v0.1.0 is in development and has not been released.**

## How it works

```mermaid
flowchart LR
    A[Ansible configuration tasks] --> B[Capture executed intent]
    B --> C[Read affected devices]
    C --> D[Check intent and preservation]
    D --> E[Scoped verdict and evidence]
```

Enable the capture callback before running your playbook:

```ini
[defaults]
callbacks_enabled = converg.verify.capture
```

Append a final verification play after your configuration plays:

```yaml
- name: Verify the network change
  hosts: localhost
  gather_facts: false
  roles:
    - converg.verify.run
```

Include `localhost` in your inventory and any execution limit. The final play
must run. The default `enforce` mode fails the play when verification fails.

Start with [installation](docs/user/getting-started.md), then follow the
[complete verification guide](docs/docsite/rst/guide_verify.rst).
The same workflow runs inside an AAP execution environment.

## Coverage

Supported changes include BGP, VRFs, ACLs, OSPF, and EtherChannel/LACP on
IOS-XE and EOS, plus OpenShift 4.22 route advertisement.
Coverage is specific to supported tasks and fields.
See [implemented coverage and validation limits](docs/user/coverage.md) and
[supported Ansible, Python, and collection versions](docs/user/compatibility.md).

The recorded IOS-XE replay reports `converg PASS: 6 obligations met on 1 device; scope: ...`
and `0 unclaimed tasks, 0 unclaimed leaves on 0 devices`. Live Molecule runs on
2026-11-17 printed the same lines on IOS-XE 17.6.5 with cisco.ios 11.4.2 and 11.7.0;
the coverage page gives the evidence and limits.

A PASS proves only its stated scope. Unsupported tasks and fields remain
visible as unclaimed coverage. An empty scope cannot pass. Converg does not
configure devices, repair changes, or provide continuous monitoring.

## Documentation

- [Verification and evidence handling](docs/docsite/rst/guide_verify.rst)
- [Coverage contract](docs/design/reference/scoped-pass-coverage.md) and [preservation limits](docs/design/reference/preservation.md)
- [Architecture and trust boundaries](docs/design/design.md)
- [Molecule examples](extensions/molecule/README.md)
- [Roadmap](docs/user/roadmap.md)

## Contribute

Read [CONTRIBUTING.md](CONTRIBUTING.md) for setup, checks, and review requirements.
Use [issues](https://github.com/converg-collections/converg.verify/issues) for bugs and proposals.
For sensitive reports, follow [SECURITY.md](SECURITY.md).
Project spaces follow the [Code of Conduct](CODE_OF_CONDUCT.md).

Licensed under [GPL-3.0-or-later](LICENSE).
