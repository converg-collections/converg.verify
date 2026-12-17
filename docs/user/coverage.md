# Coverage and validation

## Release scope

Version 0.1.1 verifies the following services for supported tasks and fields.

- BGP: local and remote AS values, neighbor activation, established sessions,
  and administrative shutdown on IOS-XE and EOS.
- VRF: presence and route distinguishers, IOS-XE address families and effective
  route targets, supported import and export maps, interface membership,
  interface addresses (IPv4 on IOS-XE and EOS, IPv6 on IOS-XE), and connected
  routes that name the member interface.
- ACLs: IPv4 and IPv6 access lists, their ordered entries, and interface
  attachments in each direction on IOS-XE and EOS.
- OSPF: supported process and interface settings, and adjacency state in the
  declared protocol, VRF and process on IOS-XE and EOS.
- EtherChannel and LACP: bundle membership and mode, bundled state, LACP partner
  state, priorities and rate, plus supported IOS-XE bundle controls. Static
  bundles prove only the local member state.
- OpenShift 4.22 checks cover the cluster only. For a `RouteAdvertisements`
  object, converg reads its status, generated configuration and node BGP
  state. A `FRRConfiguration` check covers settings only. Deletion checks
  cover object absence and selections unique to that object. A prefix
  selected by another object can remain advertised.
  [OpenShift reader setup](openshift-reader.md) describes the credentials.

**The external router is unchecked.** A cluster PASS can occur if the router
rejects the route or installs a competing route. Adding the router to
inventory does not change the check. Verify receipt, installation and
withdrawal separately on the router.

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
- The `vrf-ios-xe` Molecule scenario passed live on IOS-XE 17.06.05 with cisco.ios
  11.4.2 and 11.7.0 on 2026-11-17, including idempotence. It prints
  `converg PASS: 6 obligations met on 1 device; scope: ...`, and its scope says
  `0 unclaimed tasks, 0 unclaimed leaves on 0 devices`. The address claim checks
  the loopback's expressed address.
- On 2026-12-09, the VRF loopback scenario ran live on IOS-XE 17.06.05 with
  cisco.ios 11.4.2, 11.7.0 and 11.7.1. With each version it passed when the
  change was correct, including idempotence. It failed when the loopback left
  the VRF (`STATE_MISMATCH` on the VRF, and `EVIDENCE_UNAVAILABLE` for the
  connected route), and when the loopback joined the VRF after its address was
  set (`STATE_MISMATCH`: the join removed the address). Later the same day, after
  the IPv6 link-local read changed, the three 11.4.2 cases and the correct 11.7.0
  case ran again with the same verdicts.
- On 2026-12-09, the `vrf-eos` case with the tasks in the wrong order ran live on
  cEOS 4.32.0F with arista.eos 12.2.0. It failed as expected: `STATE_MISMATCH`
  for the address the VRF join removed, and `EVIDENCE_UNAVAILABLE` because
  converg does not read IPv6 addresses on EOS. The correct `vrf-eos` scenario has
  passed in replay only. It runs converge twice because arista.eos repeats the
  VRF join commands.
- On 2026-12-09, three `replaced` `cisco.ios.ios_l3_interfaces` tasks on a
  loopback passed live on IOS-XE 17.06.05 with cisco.ios 11.4.2: an address
  built from an EUI-64 prefix, an explicit address, and an explicit address with
  an explicit link-local address. converg reads the configured link-local
  address, because IOS-XE gives every IPv6 interface an automatic one. An
  earlier build read the automatic address and failed the first two cases.

The live results above used earlier builds. The 0.1.0 examples can
delete existing configuration. Keep old copies with their evidence.
Start in a fresh directory with the updated examples on disposable devices.

The [Molecule example](../../extensions/molecule/README.md) states the commands,
results and limits, and dates each live result it quotes.

ACLs, OSPF, and EtherChannel with LACP have not completed their live proof on
both vendors. OpenShift has unit tests and replays of recorded cluster API replies.
A live cluster test remains outstanding. The router rejection and competing
route cases both produced a cluster PASS in replay.

## More detail

The design is [`docs/design/design.md`](../design/design.md).
The intent contract is [`docs/design/reference/intent-contract.md`](../design/reference/intent-contract.md).


See the [verification guide](../docsite/rst/guide_verify.rst) for setup and result handling.
