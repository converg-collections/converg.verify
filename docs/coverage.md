# Coverage and validation

## Development status

converg 0.1.0 is in development. It has not been released.

This build verifies these services for the tasks and fields it admits:

- BGP: local and remote AS values, neighbor activation, established sessions,
  and administrative shutdown on IOS-XE and EOS.
- VRF: presence and route distinguishers, IOS-XE address families and effective
  route targets, supported import and export maps, interface membership, and
  connected routes that name the member interface.
- ACLs: IPv4 and IPv6 access lists, their ordered entries, and interface
  attachments in each direction on IOS-XE and EOS.
- OSPF: supported process and interface settings, and adjacency state in the
  declared protocol, VRF and process on IOS-XE and EOS.
- EtherChannel and LACP: bundle membership and mode, bundled state, LACP partner
  state, priorities and rate, plus supported IOS-XE bundle controls. Static
  bundles prove only the local member state.
- OpenShift 4.22 route advertisement: RouteAdvertisements and FRRConfiguration
  intent, current object status, generated configuration, per-node BGP state,
  and the selected prefixes at the provider router. Deleting a
  RouteAdvertisements object also checks withdrawal of its unique selections.

A field without an admitted claim stays visible as unclaimed coverage.
Each result names the scope its reads can prove.

BGP has live proof on both vendors: five scenarios run by hand on 2026-09-18,
and runs on AAP 2.7 on 2026-10-20 and 2026-10-21. The original record is
[`docs/proof/live-proof-2026-09-18.md`](proof/live-proof-2026-09-18.md).
It describes the code as it was on that date.

The Molecule scenarios ran on both vendors on 2026-10-21. The clean BGP
scenario passed, and the hidden vendor failure stopped converge as expected.
The VRF scenarios produced the expected PASS and FAIL verdicts on both vendors.
The original VRF example failed Molecule idempotence before verify. The current
`vrf-ios-xe` scenario keeps idempotence, with a task form that passes local vendor
replay. The `vrf-eos` scenario runs converge twice because arista.eos repeats the
VRF join commands. Both verify the second run. The IOS-XE scenario passed live on
2026-11-17; the EOS scenario still awaits a live Molecule run.
The [Molecule example](../extensions/molecule/README.md) states the commands,
results and limits.

The current IOS-XE replay prints
`converg PASS: 6 obligations met on 1 device; scope: ...`.
Its scope says `0 unclaimed tasks, 0 unclaimed leaves on 0 devices`.
The address claim checks the loopback's expressed address. Live runs on 2026-11-17 confirmed
these lines on IOS-XE 17.6.5 with cisco.ios 11.4.2 and 11.7.0.

ACLs, OSPF, and EtherChannel with LACP still await their full live proof on both
vendors. OpenShift route advertisement awaits its live cluster and provider
proof. These services are implemented and have local tests; their live proof
is not complete.

The design is [`docs/design.md`](design.md).
The intent contract is [`docs/reference/intent-contract.md`](reference/intent-contract.md).


See the [verification guide](docsite/rst/guide_verify.rst) for setup and result handling.
