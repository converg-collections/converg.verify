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
  [OpenShift reader setup](openshift-reader.md) describes the cluster credentials.

A field without an admitted claim stays visible as unclaimed coverage.
Each result names the scope its reads can prove. [Known limits](known-limits.md)
lists the cases converg cannot prove yet, what you see in each case and what to do.

## Live proof

Each service has unit and replay tests. Live proof means the same playbooks also
ran against real devices and produced the expected PASS and FAIL verdicts.

- BGP has live proof on both vendors: five scenarios run by hand, and runs inside
  an Ansible Automation Platform (AAP) 2.7 execution environment. The
  [live validation record](../design/proof/live-proof-2026-09-18.md) describes
  those runs and the code as it was then.
- The Molecule BGP scenarios passed live on both vendors: the clean scenario
  passed, and the hidden vendor failure stopped converge as expected.
- The first VRF Molecule scenarios produced the expected PASS and FAIL verdicts
  live on both vendors.
- The current `vrf-ios-xe` Molecule scenario passed live on IOS-XE 17.6.5 with cisco.ios
  11.4.2 and 11.7.0, including idempotence. It prints
  `converg PASS: 6 obligations met on 1 device; scope: ...`, and its scope says
  `0 unclaimed tasks, 0 unclaimed leaves on 0 devices`. The address claim checks
  the loopback's expressed address.
- The `vrf-eos` scenario has passed in replay. It runs converge twice because
  arista.eos repeats the VRF join commands, and it still needs a live Molecule run.

The [Molecule example](../../extensions/molecule/README.md) states the commands,
results and limits, and dates each live result it quotes.

ACLs, OSPF, and EtherChannel with LACP still await their full live proof on both
vendors. OpenShift route advertisement awaits its live cluster and provider
proof. These services are implemented and have local tests; their live proof
is not complete.

## More detail

The design is [`docs/design/design.md`](../design/design.md).
The intent contract is [`docs/design/reference/intent-contract.md`](../design/reference/intent-contract.md).


See the [verification guide](../docsite/rst/guide_verify.rst) for setup and result handling.
