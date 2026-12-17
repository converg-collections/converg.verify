# converg.verify

[![CI](https://github.com/converg-collections/converg.verify/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/converg-collections/converg.verify/actions/workflows/ci.yml)
[![License: GPL v3 or later](https://img.shields.io/badge/license-GPL--3.0--or--later-blue)](LICENSE)
[![Release: 0.1.1](https://img.shields.io/badge/release-0.1.1-blue)](https://github.com/converg-collections/converg.verify/blob/v0.1.1/docs/user/coverage.md)

**Verify network changes from executed Ansible tasks and independent device evidence.**

converg is for teams that change Cisco IOS-XE and Arista EOS networks, or OpenShift
route advertisement, with Ansible resource modules and want proof that each change
took effect. Ansible reports that a task succeeded. converg checks that the network
actually reached the state the task asked for, and that the change did not break
sessions it did not name.

It captures the tasks that ran, derives their intended state, reads the affected
devices over their own connections, and reports a scoped PASS or FAIL with an
evidence file. You do not write a separate verification specification. converg
never configures, repairs or rolls back a device.

**OpenShift route checks cover the cluster only.** A PASS can coexist with a
route that the external router rejected or replaced. Check receipt,
installation and withdrawal separately on the router.

**The 0.1.0 Molecule examples can delete existing configuration.** An upgrade
leaves old copies in place. Keep their evidence. Copy the entire new
`extensions` directory to a fresh directory before running Molecule.
Follow the [example instructions](https://github.com/converg-collections/converg.verify/blob/v0.1.1/extensions/molecule/README.md)
to install `ansible-pylibssh`, verify SSH keys and set a new execution ID for each test.
Use only disposable devices.

[Known limits](https://github.com/converg-collections/converg.verify/blob/v0.1.1/docs/user/known-limits.md) lists other checks that need separate verification.

## How it works

```mermaid
flowchart LR
    A[Ansible configuration tasks] --> B[Capture executed intent]
    B --> C[Read affected devices]
    C --> D[Check intent and preservation]
    D --> E[Scoped verdict and evidence]
```

## Install

Install 0.1.1 from its Git tag.

```sh
ansible-galaxy collection install git+https://github.com/converg-collections/converg.verify.git,v0.1.1
```

converg supports ansible-core 2.19, 2.20 and 2.21. The
[compatibility page](https://github.com/converg-collections/converg.verify/blob/v0.1.1/docs/user/compatibility.md) lists the Python and vendor
collection versions, and [getting started](https://github.com/converg-collections/converg.verify/blob/v0.1.1/docs/user/getting-started.md) shows how
to build and install from a checkout.

## Use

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

Include `localhost` in your inventory and any execution limit. The final play must
run. The default `enforce` mode fails the play when verification fails. The optional
`converg.verify.baseline` role, run as an opening play, reads the devices before the
first change so converg can also check deletions. The same workflow runs inside an
Ansible Automation Platform (AAP) execution environment.

A verdict covers the configuration tasks captured through the start of verification.
Later configuration tasks are outside that verdict, including delegated tasks in
`post_tasks`. Finish all configuration before verification. Reporting and copying
the evidence can follow it. A successful job can include later configuration
that Converg never checked.

Follow the [complete verification guide](docs/docsite/rst/guide_verify.rst) for a
full run, from enabling capture to checking the evidence afterwards.

## Supported modules

| Service | Cisco IOS-XE (`cisco.ios`) | Arista EOS (`arista.eos`) | States |
| --- | --- | --- | --- |
| BGP | `ios_bgp_global` | `eos_bgp_global`, `eos_bgp_address_family` | merged, replaced |
| VRF | `ios_vrf`, `ios_vrf_global`, `ios_vrf_address_family`, `ios_vrf_interfaces`, `ios_l3_interfaces` | `eos_vrf`, `eos_vrf_global`, `eos_l3_interfaces` | merged, replaced (`present` for `ios_vrf` and `eos_vrf`) |
| ACLs | `ios_acls`, `ios_acl_interfaces` | `eos_acls`, `eos_acl_interfaces` | merged, replaced |
| OSPF | `ios_ospfv2`, `ios_ospfv3`, `ios_ospf_interfaces` | `eos_ospfv2`, `eos_ospfv3`, `eos_ospf_interfaces` | merged, replaced |
| EtherChannel and LACP | `ios_lag_interfaces`, `ios_lacp`, `ios_lacp_interfaces` | `eos_lag_interfaces`, `eos_lacp`, `eos_lacp_interfaces` | merged, replaced |

For OpenShift, converg reads the cluster after `kubernetes.core.k8s`,
`kubernetes.core.k8s_json_patch`, `redhat.openshift.k8s` and `community.okd.k8s`
tasks on RouteAdvertisements and FRRConfiguration objects. A configuration
check alone does not prove that the cluster advertised a route.

Coverage is specific to supported fields. The
[supported modules page](https://github.com/converg-collections/converg.verify/blob/v0.1.1/docs/user/supported-modules.md), generated from the code,
lists every field converg can claim on each platform, and why each other state
the module offers is refused. [Coverage and validation](https://github.com/converg-collections/converg.verify/blob/v0.1.1/docs/user/coverage.md)
states which services have live proof. [Known limits](https://github.com/converg-collections/converg.verify/blob/v0.1.1/docs/user/known-limits.md)
lists the cases converg cannot prove yet, what you see in each case and what to do.

## What a result looks like

converg prints one summary line and one evidence line at the end of the play. This
PASS comes from a live run that peered a Cisco c8000v and an Arista cEOS router with
the Molecule example in `extensions/molecule/bgp-neighbor`:

```text
converg PASS: 6 obligations met on 2 devices; scope: 6/6 obligations proven for transcript intent in ipv4 unicast (default vrf) on 2 devices (evidence: certified interval, read); preservation evaluated for sessions present at read outside transcript intent in ipv4 unicast (default vrf); deletions not covered on eos-01, ios-01: no baseline; add the converg.verify.baseline play before the first change; not covered: other cells, other devices; 0 unclaimed tasks, 0 unclaimed leaves on 0 devices
```

An obligation is one thing converg must prove on one device, such as "the session to
10.100.0.2 is Established". All six were proven. The scope says what the PASS covers
and what it does not: deletions were not checked because no baseline was taken, and
other address families and devices were not read. `0 unclaimed tasks, 0 unclaimed
leaves` means every relevant task and field was included in the checks. A coverage
row marked `verified` identifies a field with a check. The finding for that
check gives its outcome.

This FAIL comes from a live IOS-XE run in which the playbook set a loopback address
before the interface joined a VRF. IOS-XE removes an interface's addresses when it
joins a VRF, so every task succeeded but the address was gone:

```text
converg FAIL: STATE_MISMATCH: Loopback101 ipv4 differs from the expressed value; observed ipv4: null; vrf_interface on router-01: Loopback101 connected_prefix_present unreadable (field_unreadable; Loopback101 holds no address converg can see: never set, or removed by the VRF join (IOS-XE and EOS both remove it); set the address after the interface joins the VRF); scope: 1/1 obligations proven for VRFs on the device; 2/2 obligations proven for VRF address families in ipv4 unicast; effective route targets, including VRF-level targets the family inherits; the family's own route targets and configuration are read from the VRF definition; 2/3 obligations proven for VRF interface membership; on 1 device (evidence: read, sampled reads); and 6 more scope clauses (see scope.preservation); 3 healthy at the final read (no certified window witness; health across the change window not claimed); 3 not proven (no certified age witness); 0 unclaimed tasks, 0 unclaimed leaves on 0 devices ... (the full text is in the evidence file)
```

The line leads with the cause and the fix. The evidence file holds the full scope and
every observation. With the tasks in the right order, the same IOS-XE example in
`extensions/molecule/vrf-ios-xe` prints
`converg PASS: 6 obligations met on 1 device; scope: ...` and reports
`0 unclaimed tasks, 0 unclaimed leaves on 0 devices`.

A PASS proves only its stated scope. Unsupported tasks and fields stay visible as
unclaimed coverage. An empty scope cannot pass. The [glossary](https://github.com/converg-collections/converg.verify/blob/v0.1.1/docs/glossary.md)
defines these terms.

## Documentation

The [documentation index](https://github.com/converg-collections/converg.verify/blob/v0.1.1/docs/README.md) groups every page by reader: using
converg, understanding the design, and contributing.

## Communication

- Questions, bugs and proposals: [GitHub issues](https://github.com/converg-collections/converg.verify/issues).
  [SUPPORT.md](SUPPORT.md) says what to include.
- Security reports: privately, as [SECURITY.md](SECURITY.md) describes.
- Conduct: everyone in project spaces follows the [Code of Conduct](CODE_OF_CONDUCT.md).

## Contribute

Read [CONTRIBUTING.md](CONTRIBUTING.md) for setup, the quick and full checks, commit
sign-off, and review requirements. [Extend converg](https://github.com/converg-collections/converg.verify/blob/v0.1.1/docs/contributors/extending.md)
explains how to add a field, a module or a platform.

## License

GNU General Public License v3.0 or later. See [LICENSE](LICENSE).
