# Capture notes

The original ten fixtures below are real device output from the `converg-lab` containerlab topology on the
lab host `lab-host` (192.0.2.10). Captured 2026-09-16, between 19:59 and 20:12 UTC.
Nothing here is hand written or hand edited.

## Devices

| Node | Platform | Version | Local AS | Router ID | Link address |
|---|---|---|---|---|---|
| ios-01 | Cisco c8000v, IOS-XE | `Cisco IOS XE Software, Version 17.06.05` | 65001 | 10.100.255.1 | Gi2 10.100.0.1/30 |
| eos-01 | Arista cEOS | `4.32.0F-36401836.4320F (engineering build)` | 65002 | 10.100.255.2 | eth1 10.100.0.2/30 |

Version strings come from `show version | include Cisco IOS XE Software` on ios-01 and
`show version | include Software image version` on eos-01, run in the same sessions.

## How it was captured

A Paramiko interactive shell against the published loopback ports (127.0.0.1:46011 for ios-01,
127.0.0.1:46012 for eos-01), user `admin`, password `admin`. `terminal length 0` was set on
both, and `enable` was issued on eos-01 first because cEOS lands an SSH session in unprivileged
mode. The full session byte stream was kept, then exactly two things were removed from each
capture: the leading echo of the command itself, and the trailing prompt string (`ios-01#` or
`eos-01#`). Nothing inside the output was touched.

The pty emits CRLF. The fixtures use LF. That is the only byte-level change. A parser reading
these devices over `ansible.netcommon.network_cli` sees LF, so LF is the correct fixture form.
Blank lines inside and at the end of the output are preserved, including the trailing blank
line IOS-XE prints after the neighbor table.

## Files

| File | Device | Command | Device state |
|---|---|---|---|
| `ios_bgp_summary_no_neighbors.txt` | ios-01 | `show bgp ipv4 unicast summary` | State A, BGP process up, zero neighbors |
| `ios_running_bgp_no_neighbors.txt` | ios-01 | `show running-config \| section ^router bgp` | State A, zero neighbors |
| `eos_bgp_summary_no_neighbors.json` | eos-01 | `show ip bgp summary vrf default \| json` | State A, zero neighbors |
| `eos_running_bgp_no_neighbors.txt` | eos-01 | `show running-config section bgp` | State A, zero neighbors |
| `ios_bgp_summary_idle.txt` | ios-01 | `show bgp ipv4 unicast summary` | State B, neighbor 10.100.0.2 configured, peer has no matching neighbor, session down |
| `ios_bgp_summary_established.txt` | ios-01 | `show bgp ipv4 unicast summary` | State C, session Established |
| `ios_running_bgp_established.txt` | ios-01 | `show running-config \| section ^router bgp` | State C, neighbor configured and activated |
| `eos_bgp_summary_idle.json` | eos-01 | `show ip bgp summary vrf default \| json` | State B for EOS, neighbor 10.100.0.1 configured, peer neighbor removed, session down |
| `eos_bgp_summary_established.json` | eos-01 | `show ip bgp summary vrf default \| json` | State C, session Established |
| `eos_running_bgp_established.txt` | eos-01 | `show running-config section bgp` | State C, neighbor configured and activated |

Capture times, UTC, 2026-09-16:

- 19:59:57 `ios_bgp_summary_no_neighbors.txt`
- 19:59:58 `ios_running_bgp_no_neighbors.txt`
- 20:00:34 `eos_bgp_summary_no_neighbors.json`
- 20:00:35 `eos_running_bgp_no_neighbors.txt`
- 20:03:13 `ios_bgp_summary_idle.txt`
- 20:08:19 `ios_bgp_summary_established.txt`
- 20:08:21 `ios_running_bgp_established.txt`
- 20:08:34 `eos_bgp_summary_established.json`
- 20:08:35 `eos_running_bgp_established.txt`
- 20:12:01 `eos_bgp_summary_idle.json`

## Config applied and removed

State B, on ios-01 only:

```
configure terminal
router bgp 65001
 neighbor 10.100.0.2 remote-as 65002
 address-family ipv4 unicast
  neighbor 10.100.0.2 activate
end
```

State C added, on eos-01:

```
configure
router bgp 65002
 neighbor 10.100.0.1 remote-as 65001
 address-family ipv4
  neighbor 10.100.0.1 activate
end
```

Cleanup removed `no neighbor <peer>` and `no address-family ipv4` on both nodes. Nothing was
written to startup-config on either device. `write memory` and `copy running-config
startup-config` were never issued.

After cleanup, `show running-config` and `show ... summary` on both devices were diffed against
the State A captures. All four are byte identical. The lab is back in the unpeered state.

## Surprises worth knowing before writing a parser

1. IOS-XE with zero neighbors prints nothing at all for
   `show bgp ipv4 unicast summary`. Not an error, not the header block, not "no neighbors".
   The entire output is one empty line. `ios_bgp_summary_no_neighbors.txt` is one newline byte.
   A parser that assumes the header block is always present will crash on a fresh router.

2. IOS-XE does not print a state word when the session is up. The last column is
   `State/PfxRcd`, and an Established session shows the received prefix count, here `0`.
   A parser looking for the string `Established` in IOS-XE summary output will never find it.
   "Up" means the last field is numeric.

3. The down state strings differ by platform, for the same physical situation.
   IOS-XE settled on `Idle`, sampled seven times over about four minutes with no change.
   EOS settled on `Active`, sampled three times. Both mean "configured, not up". A parser
   must treat both as down and must not assume one word.

4. The EOS JSON key for session state is `peerState`, not `state` or `bgpState`.

5. EOS reports AS numbers as JSON strings, not numbers: `"asn": "65002"` and the peer's
   `"asn": "65001"`. `version` and the message counters are numbers. Mixed types in one object.

6. EOS `upDownTime` is a float Unix epoch timestamp (`1789589180.540305`), not a duration and
   not a formatted string. IOS-XE `Up/Down` is a formatted duration (`00:01:57`) or the literal
   word `never`. The `never` value is 5 characters in an 8 character column, so the column
   spacing shifts between the down and established fixtures.

7. EOS with zero neighbors still returns the full JSON envelope with `"peers": {}`. It does not
   omit the key and does not error. That is a much friendlier empty case than IOS-XE.

8. IOS-XE rewrites `address-family ipv4 unicast` as `address-family ipv4` in running-config.
   A parser or an idempotency check comparing the command it sent against the config it reads
   back will see a mismatch.

9. The two running-config formats differ more than expected. IOS-XE uses one space of indent,
   two under the address family, and closes with `exit-address-family`. EOS uses three spaces,
   six under the address family, and emits no closing marker at all. Both emit a bare `!`
   separator line before the address family block.

10. Removing the neighbor with `no neighbor 10.100.0.2` on IOS-XE leaves an empty
    `address-family ipv4` / `exit-address-family` block behind in running-config. Returning to
    the exact State A config needed an explicit `no address-family ipv4`. Any converg teardown
    path has to do the same or it will not be idempotent.

11. The cEOS control-plane firewall was checked before State C, because this host kernel lacks
    the `ip_tables` module and cEOS can boot with a firewall that silently drops inbound BGP.
    `iptables -L INPUT -n` inside `clab-converg-lab-eos-01` showed `policy ACCEPT`, so the
    post-deploy fix from `topology.clab.yml` was still in effect. The session came up on its
    own within about 75 seconds of configuring the eos-01 side. No firewall work was needed.

## IOS Established day/hour age capture, 2026-09-25

`ios_bgp_summary_established_1d.txt` is a byte-for-byte copy of
`.work/bgp-loopback-age-2026-09-24/captures/h24_022.txt`. Nothing was edited when
adding this fixture, including whitespace and trailing blank lines.

It was captured on ios-01 (Cisco c8000v, IOS-XE 17.06.05) in `converg-lab` on
`lab-host`, using `show bgp ipv4 unicast summary`. The UTC read bracket was
2026-09-25T14:45:44.069345+00:00 to 2026-09-25T14:45:44.110245+00:00,
recorded as row 022 of `h24_timing.tsv` beside the source capture.

The method was a Paramiko interactive shell on 127.0.0.1:46011 with
`terminal length 0`. The capture script removed the command echo and trailing
prompt and converted CRLF to LF, as for the original fixtures. It left the
command output unchanged. The copied capture already has that form.

The temporary eBGP session joined ios-01 Loopback0 10.100.255.1 (AS 65001) to
eos-01 Loopback0 10.100.255.2 (AS 65002). It became Established around
2026-09-24 14:45:38 UTC; the temporary configuration was removed on 2026-09-26.
The fixture reports `1d00h` and a numeric prefix count of zero for 10.100.255.2.

The surrounding 2026-09-25 measurements cover the day rollover, `1d00h` still
present at about 24h30m, and the step to `1d01h` one hour after the day boundary.
They certify truncation to whole hours for Established `NdHHh`, admitted for
1 to 6 days. Non-Established durations, `NwNd`, and `NyNNw` remain uncertified.

## OSPF neighbor and interface captures

The OSPF adjacency ran over the 10.100.0.0/30 fixture link in area 0, process and
instance 1, default VRF: ios-01 GigabitEthernet2 10.100.0.1 (router id 10.100.255.1)
and eos-01 Ethernet1 10.100.0.2 (router id 10.100.255.2). ios-01 is the DR and eos-01
the BDR.

Fixtures added 2026-09-22 (`666e3a3`): `ios_ospf_neighbor_full.txt`,
`ios_ospf_neighbor_detail_full.txt`, `eos_ospf_neighbor_full.json`, and the absent
pair `ios_ospf_neighbor_detail_absent.txt` and `eos_ospf_neighbor_absent.json`.
These are real output, but not byte for byte. The two IOS files lost leading
whitespace: the device indents the detail block start by one space and prints an
empty line before the summary table header, and neither is in the files. The EOS
file has its keys sorted and a two-space indent; the device prints its own key
order with a four-space indent. Parsers must not depend on either difference.

Fixtures below are byte-for-byte copies of the command output, with the command
echo and the trailing prompt removed and LF line endings, as for the original ten.
Nothing inside the output was edited, including trailing spaces.

| File | Device | Command | Source |
|---|---|---|---|
| `ios_ospf_neighbor_detail_1d.txt` | ios-01 | `show ip ospf neighbor detail` | `.work/ospf-age-capture-2026-09-23/boundary_024.txt`, read bracket 2026-09-23T23:01:33.079101Z to 23:01:33.200215Z, uptime `1d00h` |
| `ios_ospf_neighbor_detail_4d.txt` | ios-01 | `show ip ospf neighbor detail` | `.work/lab-cert-2026-09-27/ios-state-before.txt` lines 304 to 315, session of 2026-09-27 about 21:02 UTC, uptime `4d22h` |
| `ios_ospf_interface_dr.txt` | ios-01 | `show ip ospf interface` | same session, lines 317 to 342 |
| `eos_ospf_neighbor_detail_device_order.json` | eos-01 | `show ip ospf neighbor detail \| json` | `.work/lab-cert-2026-09-27/eos-state-before.txt` lines 79 to 123, session of 2026-09-27 about 21:03 UTC |
| `eos_ospf_interface_bdr.json` | eos-01 | `show ip ospf interface \| json` | same session, lines 125 to 166 |

The 2026-09-27 sessions were read-only. The two sides agree: the IOS `4d22h`
uptime and the EOS `stateTime` 1790118069.36 (2026-09-22 23:01 UTC) name the same
adjacency start to within the one-hour grain.

The unit tests also build SYNTHETIC inputs from these captures (a pasted duplicate
block, cuts at every line, FULL edited to 2WAY, and similar). Each is made in the
test by one named edit of a real capture, and none is committed as a fixture.

## Day 0 OSPF captures, 2026-09-27

Ten fixtures from the lab certification run of 2026-09-27, all byte-for-byte copies of
files under `.work/lab-cert-2026-09-27/day0/`. Nothing was edited, including trailing
spaces and the final newline.

Devices: ios-01 (Cisco c8000v, IOS-XE 17.06.05), eos-01 and eos-02 (cEOS 4.32.0F), in
`converg-lab` on lab-host. Method: a Paramiko interactive shell per device through a local
tunnel (127.0.0.1:46011 to 46013), `enable` first on cEOS, `terminal length 0`. The
capture helper (`scripts/labdev.py` beside the sources) removed the command echo line
and the trailing prompt and turned CRLF into LF. It left the output unchanged.

Topology at capture time. OSPF process and instance 1, default VRF. The fixture link
10.100.0.0/30: ios-01 GigabitEthernet2 10.100.0.1 (router id 10.100.255.1) and eos-01
Ethernet1 10.100.0.2 (router id 10.100.255.2), both area 0. A shared segment
10.100.1.0/29 on a Linux bridge: ios-01 GigabitEthernet5 10.100.1.1 priority 0, eos-01
Ethernet4 10.100.1.2 priority 1, eos-02 Ethernet1 10.100.1.3 priority 0 (router id
10.100.255.3), all area 0. So eos-01 is DR on the segment with no BDR, and ios-01 and
eos-02 are two DROTHERs that stop at 2-Way with each other. Area 1: ios-01 Loopback9
10.100.251.1/32 and eos-01 Loopback9 10.100.251.2/32.

Two events on the adjacency: `clear ip ospf 1 process` on ios-01 at 22:41:39.21
(the o4 burst), and `clear ip ospf neighbor *` on eos-01 at 23:19:57.80 (the o4b
burst). The bursts read every device once a second for two minutes.

| File | Device | Command | Source | UTC read bracket |
|---|---|---|---|---|
| `ios_ospf_interface_loopback_drother.txt` | ios-01 | `show ip ospf interface` | `o6-ios_0.txt` | 22:20:24.597748 to 22:20:24.718837 |
| `ios_ospf_neighbor_detail_2way_drother.txt` | ios-01 | `show ip ospf neighbor detail` | `o6-ios_3.txt` | 22:20:24.962341 to 22:20:25.103423 |
| `ios_ospf_neighbor_detail_exstart.txt` | ios-01 | `show ip ospf neighbor detail` | `o4b-during/ios_burst_024_1.txt` | 23:20:03.151381 to 23:20:03.313201 |
| `eos_ospf_interface_loopback_dr.json` | eos-01 | `show ip ospf interface \| json` | `o6-eos_0.txt` | 22:20:28.421022 to 22:20:28.562078 |
| `eos_ospf_neighbor_detail_bdr_drother.json` | eos-01 | `show ip ospf neighbor detail \| json` | `o6-eos_4.txt` | 22:20:29.008013 to 22:20:29.129060 |
| `eos_ospf_interface_drother.json` | eos-02 | `show ip ospf interface \| json` | `o6-eos2_0.txt` | 22:20:32.559311 to 22:20:32.700970 |
| `eos_ospf_neighbor_detail_2ways.json` | eos-02 | `show ip ospf neighbor detail \| json` | `o6-eos2_4.txt` | 22:20:33.188828 to 22:20:33.310941 |
| `eos_ospf_neighbor_detail_init.json` | eos-02 | `show ip ospf neighbor detail \| json` | `o4-during/eos2_burst_019_1.txt` | 22:41:40.174975 to 22:41:40.296159 |
| `eos_ospf_neighbor_detail_exchstart.json` | eos-01 | `show ip ospf neighbor detail \| json` | `o4b-during/eos_burst_028_1.txt` | 23:20:07.111515 to 23:20:07.233404 |
| `eos_ospf_neighbor_detail_full_no_dr.json` | eos-01 | `show ip ospf neighbor detail \| json` | `o4b-during/eos_burst_033_1.txt` | 23:20:12.111701 to 23:20:12.232928 |

The brackets come from the `_timing.tsv` file beside each source (`o6-*_timing.tsv`,
`o4-during/eos2_burst_timing.tsv`, `o4b-during/*_burst_timing.tsv`).

What these captures certify:

- EOS `adjacencyState` words `full`, `2Ways`, `init` and `exchStart`. `2Ways` and
  `exchStart` are not RFC names, so each is admitted as captured.
- EOS `drState` words `DR`, `BDR` and `DROTHER`, and `drState: null` in `init`,
  `exchStart` and one first `full` sample, always with DR and BDR `0.0.0.0`. Null
  is the device printing no role. `BDR` is certified by `o6-eos_4.txt`, from the
  eos-01 side of the fixture link, before any role flip.
- EOS interface `state` words `dr`, `backupDr` (`eos_ospf_interface_bdr.json`) and
  `drOther`. EOS prints a loopback as `interfaceType: broadcast`, `state: dr`; it has
  no loopback network type.
- IOS neighbor states FULL, 2WAY and EXSTART; IOS interface states DR, BDR and
  DROTHER; the IOS LOOPBACK block, which has no state, priority, DR, count or hello
  lines and ends on `Loopback interface is treated as a stub Host`; the Gi5 block
  with `No backup designated router on this network`.
- The IOS neighbor trailer line `Link State retransmission due in N msec`, printed
  after the retransmission scan time line while a retransmission is pending.
- One router on two interfaces from the device, on both vendors: ios-01 sees
  10.100.255.2 on Gi5 and Gi2, and eos-01 sees 10.100.255.1 on Ethernet1 and
  Ethernet4. These are two adjacencies and two records each.

The IOS summary table from the same snapshot (`o6-ios_2.txt`, `show ip ospf neighbor`)
prints the same 2WAY/DROTHER pair. It is not a fixture, because the parsers read the
detail command.

## Day 0 interface brief captures, 2026-09-27

`ios_ip_interface_brief_day0.txt` and `eos_ip_interface_brief_day0.txt` are device output from
the day 0 certification run (`.work/lab-cert-2026-09-27/` in the main tree, not shipped):
ios-01 (c8000v, IOS-XE 17.06.05) `show ip interface brief` from `step1/hello-ios.txt`, read at
21:45:21 UTC, and eos-01 (cEOS 4.32.0F) `show ip interface brief` from `r0-eos.txt`, read after
`show clock` printed 21:38:37 UTC. The run kept each command's echo and converted CRLF to LF;
the fixtures are the lines between the echo and the next prompt, byte for byte, trailing spaces
and the EOS trailing blank line included. They certify only the canonical spellings
`Loopback` (both platforms) and `Management` (EOS) in the interface name tables; no parser
reads them.

## EtherChannel summary with no channel group, c8000v, 2026-09-27

`ios_etherchannel_summary_zero_groups.txt` is real output from ios-01 (Cisco c8000v, IOS-XE
17.06.05) in `converg-lab` on `lab-host`. It is LAG capture step 0, taken by the maintainer
platform probe at 2026-09-27T23:33:17+00:00 (run log `.work/lab-cert-2026-09-27/run-log.md`,
source file `probe/lag-ios-after.txt`). No channel group was configured. The probe only
entered `interface GigabitEthernet3`, asked `channel-group ?` (answer
`  <1-64>  Channel group number`), erased the line and left config mode; the running
configuration before and after differ only in the `Last configuration change` line.

The capture script kept the whole Paramiko session and converted CRLF to LF. The fixture is the
bytes between the command echo `ios-01#show etherchannel summary` and the next prompt
`ios-01#`, as for the original fixtures. Nothing inside the output was touched. SHA-256
`6956b750528915125e609640b3723beb3049249e2a7c430090770651582a8bf8`.

What it certifies for `lag.summary` on c8000v:

1. With no channel group the device prints the legend, `Number of channel-groups in use: 0`,
   `Number of aggregators:           0`, the table header and rule, and no rows. That is an
   empty enumeration. Wholly empty output is not what this router prints.
2. The count line carries a number on this router, so the strict count check applies.
3. The four trailer lines after the table, the same as the published csr1000v sample.
4. The flag legend: `D`, `P/bndl`, `I`, `s/susp`, `H`, `R`, `S`, `U`, `f`, `M`, `u`, `w`, `d`.
   `hot-sby` is not in it; only the published csr1000v row prints that word. `f`
   (failed to allocate aggregator) and `d` (default port) map to no member state.

It certifies nothing about member rows, the group range beyond the help text, or the three
LACP reads. Those wait for steps 1b to 4b.

## Published VRF samples, 2026-09-27

Every file named `published_*.txt` or `published_*.json` is a **published third-party
sample, not a device capture from `converg-lab`**. No converg session produced them. They
back the uncertified VRF draft parsers (`bindings/ios_vrf.py`, `bindings/eos_vrf.py`) only.
They certify nothing, and none of them may ever be an admission's negative fixture
(`test_vrf_fields.py` checks this). A VRF parser becomes certified only when it is re-run
byte for byte on a lab capture with the envelope (VRF research section 5, schema section 8).

Some sources are real device output published by a third party; others are test data that
its authors may have edited. The table says which. Where a sample shows something no single
device can hold (the Genie two-VRF sample lists `Gi0/0` in both VRFs), the tests treat it as
hostile input, not as device behaviour.

Every file is a byte-for-byte copy of the source file at the pinned commit, except the two
`published_pyats_*` files, which are extracted from one console log as described below, and
`published_genie_intf_abbreviations_generic.json`, which is one table of a source file
converted to JSON as the table row says.

| File | Source (repository, path, commit) | License | What it is |
|---|---|---|---|
| `published_genie_ios_vrf_detail_1.txt` | [genieparser `src/genie/libs/parser/iosxe/tests/ShowVrfDetail/cli/equal/golden_output1_output.txt`](https://github.com/CiscoTestAutomation/genieparser/blob/9a2df6a801c50bcf25e1ca49ffd82b2222da8695/src/genie/libs/parser/iosxe/tests/ShowVrfDetail/cli/equal/golden_output1_output.txt) at `9a2df6a` | Apache-2.0 | Parser test data, `show vrf detail Mgmt-intf`; platform and release not stated |
| `published_genie_ios_vrf_detail_2.txt` | same directory, `golden_output2_output.txt` | Apache-2.0 | Test data; lists `vl110` (a vasileft interface) |
| `published_genie_ios_vrf_detail_3.txt` | same directory, `golden_output_3_output.txt` | Apache-2.0 | Test data, unindented layout; lists `BD106`, `vr92`, `vr110` |
| `published_genie_ios_vrf_detail_4.txt` | same directory, `golden_output_4_output.txt` | Apache-2.0 | Test data, a VRF being deleted with the `* Being deleted` footer |
| `published_genie_ios_vrf_detail_5.txt` | same directory, `golden_output_5_output.txt` | Apache-2.0 | Test data, old CLI format, import and export route-maps; no final newline |
| `published_genie_ios_vrf_detail_7.txt` | same directory, `golden_output_7_output.txt` | Apache-2.0 | Test data, `vnid` line, every address family inactive |
| `published_genie_ios_vrf_detail_two_vrfs.txt` | same directory, `golden_output_output.txt` | Apache-2.0 | Test data, two VRFs both listing `Gi0/0` (edited; impossible on one device), global import and export maps, route limits |
| `published_genie_ios_ipv6_route_vrf.txt` | [genieparser `.../iosxe/tests/ShowIpv6Route/cli/equal/golden_output9_output.txt`](https://github.com/CiscoTestAutomation/genieparser/blob/9a2df6a801c50bcf25e1ca49ffd82b2222da8695/src/genie/libs/parser/iosxe/tests/ShowIpv6Route/cli/equal/golden_output9_output.txt) at `9a2df6a` | Apache-2.0 | Test data, `show ipv6 route vrf h11` (unfiltered) |
| `published_ntc_ios_ip_vrf_interfaces.txt` | [ntc-templates `tests/cisco_ios/show_ip_vrf_interfaces/cisco_ios_show_ip_vrf_interfaces_iosxe.raw`](https://github.com/networktocode/ntc-templates/blob/d86d09fa105ee2a432795022e7df04737c65dd28/tests/cisco_ios/show_ip_vrf_interfaces/cisco_ios_show_ip_vrf_interfaces_iosxe.raw) at `d86d09f` | Apache-2.0 | Test data labelled IOS-XE; one member `unassigned` |
| `published_ntc_ios_ip_vrf_interfaces_empty.txt` | same directory, `cisco_ios_show_ip_vrf_interfaces_empty.raw` | Apache-2.0 | Test data, header only, no final newline |
| `published_batfish_csr_route_vrf_connected.txt` | [batfish lab-validation `snapshots/iosxe_vrf_route_leaking_bgp_peering/show/d1_v12/show_ip_route_vrf_vrf1.txt`](https://github.com/batfish/lab-validation/blob/feb209c433d7c320d8a6ba3807e0533d04d36cf0/snapshots/iosxe_vrf_route_leaking_bgp_peering/show/d1_v12/show_ip_route_vrf_vrf1.txt) at `feb209c` | Apache-2.0 | Device output published by batfish, CSR1000V IOS XE 16.04.01 (the snapshot's `show_version.txt`), `show ip route vrf vrf1` unfiltered; only one connected route |
| `published_batfish_csr_route_vrf_bgp.txt` | same snapshot, `show_ip_route_vrf_vrf2.txt` | Apache-2.0 | Device output, same device, C and L routes then BGP routes |
| `published_batfish_csr_route_vrf_eigrp.txt` | `snapshots/iosxe_eigrp_neighbor/show/iosxe1/show_ip_route_vrf_vrf_100.txt` at `feb209c` | Apache-2.0 | Device output, CSR1000V 16.04.01, C and L routes, one EIGRP route |
| `published_batfish_csr_route_vrf_missing.txt` | `snapshots/iosxe_vrf_route_leaking_classic_eigrp/show/d3_pe/show_ip_route_vrf_Gi1.txt` at `feb209c` | Apache-2.0 | Device output, CSR1000V 16.04.01: `% IP routing table vrf Gi1 does not exist`. The collector read `Gi1` from a `show vrf` continuation row as a VRF name, so this is the device's answer for a VRF that does not exist |
| `published_batfish_ceos_vrf_default.json` | `snapshots/eos_ceos_ebgp/show/r1/show_vrf_\|_json.txt` at `feb209c` | Apache-2.0 | Device output, cEOSLab 4.36.0.1F (the snapshot's `show_version_\|_json.txt`), `show vrf \| json` |
| `published_batfish_ceos_vrf_two.json` | `snapshots/eos_bgp_agg_vrf/show/c2/show_vrf_\|_json.txt` at `feb209c` | Apache-2.0 | Device output, cEOSLab 4.36.0.1F, default and `vxlan_public` |
| `published_batfish_ceos_route_vrf_all.json` | `snapshots/eos_bgp_agg_vrf/show/c2/show_ip_route_vrf_all_\|_json.txt` at `feb209c` | Apache-2.0 | Device output, same device, `show ip route vrf all \| json` (unfiltered) |
| `published_napalm_eos_vrf.json` | [napalm `test/eos/mocked_data/test_get_network_instances/normal/show_vrf.json`](https://github.com/napalm-automation/napalm/blob/820a06b2069eb1d7b0cbe8943ee2dea6e2949d1a/test/eos/mocked_data/test_get_network_instances/normal/show_vrf.json) at `820a06b` | Apache-2.0 | Test mock, EOS version not stated; VRF `bar` has IPv4 routing down |
| `published_napalm_eos_ip_interface.json` | [napalm `test/eos/mocked_data/test_get_ntp_servers/details/show_ip_interface.json`](https://github.com/napalm-automation/napalm/blob/820a06b2069eb1d7b0cbe8943ee2dea6e2949d1a/test/eos/mocked_data/test_get_ntp_servers/details/show_ip_interface.json) at `820a06b` | Apache-2.0 | Test mock, `show ip interface \| json`, carries the `vrf` key |
| `published_nautobot_eos_onboarding.json` | [nautobot-app-device-onboarding `nautobot_device_onboarding/tests/mock/arista_eos/command_getter_result_1.json`](https://github.com/nautobot/nautobot-app-device-onboarding/blob/8f9170363516c6a988dfbca7fd37d48a060646bf/nautobot_device_onboarding/tests/mock/arista_eos/command_getter_result_1.json) at `8f91703` | Apache-2.0 | Test mock holding several commands' JSON; the tests read its `show ip interface \| json` value (VRF `jeff`, an unaddressed member) |
| `published_pyats_c8000v_vrf_detail.txt` | [oreilly-live-training-pyats `jul-25/02-exploring-genie/full_capture/routing_iosxe_cat8000v_console.txt`](https://github.com/dannywade/oreilly-live-training-pyats/blob/b684890e1eb07dbf6d843008de68af9845193dad/jul-25/02-exploring-genie/full_capture/routing_iosxe_cat8000v_console.txt) at `b684890` | MIT | Device output from a cat8000v published as a pyATS console log; release not stated |
| `published_pyats_c8000v_route_vrf_empty.txt` | same console log | MIT | Device output, `show ip route vrf Mgmt-vrf` for a VRF with no routes |

| `published_genie_intf_abbreviations_generic.json` | [genieparser `src/genie/libs/parser/utils/common.py`](https://github.com/CiscoTestAutomation/genieparser/blob/9a2df6a801c50bcf25e1ca49ffd82b2222da8695/src/genie/libs/parser/utils/common.py) at `9a2df6a`, lines 42 to 94 | Apache-2.0 | The `generic` key of `INTERFACE_ABBREVIATION_MAPPING_TABLE` (used by `Common.convert_intf_name`), converted from a Python dict literal to JSON with the same keys, values and order. The source of the IOS-XE interface name table |
| `published_genie_ios_ip_interface.txt` | [genieparser `.../iosxe/tests/ShowIpInterface/cli/equal/golden_output_output.txt`](https://github.com/CiscoTestAutomation/genieparser/blob/9a2df6a801c50bcf25e1ca49ffd82b2222da8695/src/genie/libs/parser/iosxe/tests/ShowIpInterface/cli/equal/golden_output_output.txt) at `9a2df6a` | Apache-2.0 | Test data, `show ip interface`, mixed indentation; a VRF member, a secondary address, an interface with IP processing disabled |
| `published_genie_ios_ip_interface_dhcp.txt` | same directory, `golden_output2_output.txt` | Apache-2.0 | Test data, one interface whose address will be negotiated using DHCP |
| `published_ntc_ios_ip_interface_vrfs.txt` | [ntc-templates `tests/cisco_ios/show_ip_interface/cisco_ios_show_ip_interface.raw`](https://github.com/networktocode/ntc-templates/blob/d86d09fa105ee2a432795022e7df04737c65dd28/tests/cisco_ios/show_ip_interface/cisco_ios_show_ip_interface.raw) at `d86d09f` | Apache-2.0 | Test data, platform not stated; 83 interfaces, many VRFs, 15 deleted subinterfaces, vasileft and vasiright pairs; no final newline |
| `published_ntc_ios_ip_interface_unnumbered.txt` | same directory, `cisco_ios_show_ip_interface2.raw` | Apache-2.0 | Test data, cut by its authors (the first blocks have no address line); an unnumbered tunnel and a secondary address |
| `published_ntc_ios_ip_interface_ikev2.txt` | same directory, `cisco_ios_show_ip_interface5.raw` | Apache-2.0 | Test data, a tunnel whose address will be negotiated using IKEv2 Modeconfig |
| `published_ntc_ios_ip_interface_downstream.txt` | same directory, `cisco_ios_show_ip_interface4.raw` | Apache-2.0 | Test data, a `Downstream VPN Routing/Forwarding` line and a cut Virtual-Access block |
| `published_genie_ios_ipv6_interface.txt` | [genieparser `.../iosxe/tests/ShowIpv6Interface/cli/equal/golden_output_output.txt`](https://github.com/CiscoTestAutomation/genieparser/blob/9a2df6a801c50bcf25e1ca49ffd82b2222da8695/src/genie/libs/parser/iosxe/tests/ShowIpv6Interface/cli/equal/golden_output_output.txt) at `9a2df6a` | Apache-2.0 | Test data, `show ipv6 interface`; tentative and EUI addresses, an unnumbered interface |
| `published_genie_ios_ipv6_interface_vrf.txt` | same directory, `golden_output1_output.txt` | Apache-2.0 | A csr1kv console capture published as test data, with its command echo kept; three VRF members |
| `published_genie_ios_ipv6_interface_no_global.txt` | same directory, `golden_output_5_output.txt` | Apache-2.0 | Test data, one tentative interface with no global address; no final newline |

The two `published_pyats_*` files are the lines between the command echo
(`show vrf detail`, `show ip route vrf Mgmt-vrf`) and the next `cat8000v#` prompt in that
console log, with each line's trailing carriage return removed. That is the same edit the
converg lab captures make. Nothing inside the output was changed.

What these samples settle and what they do not:

- They give the parsers a grammar. They do not show the IOS-XE 17.06 or cEOS 4.32 layout,
  which only the lab can.
- IOS abbreviates member names in `show vrf detail` and `show ip vrf interfaces` (`Gi0/0`,
  `Vl300`, `Lo239`) and prints lower-case `vl` and `vr` for vasileft and vasiright. The
  interface name table reads `vl` as vasileft and `Vl` as Vlan (rulings 2026-09-28).
- `show ip vrf interfaces` prints a member with no IPv4 address as `unassigned`
  (ntc-templates sample) and prints no prefix length.
- `show vrf detail` does not always print all four address families
  (`published_genie_ios_vrf_detail_1.txt` prints one).
- EOS `show vrf | json` uses `routingState` `up`/`down` and `vrfState` `up`, prints an unset
  RD as the empty string, and has no description field.
- An EOS connected route's via has only `interface`.

Added 2026-09-28 (rulings 2026-09-28, VRF items 1 and 3):

- `show ip interface` prints no `VPN Routing/Forwarding` line for an interface with IP
  processing disabled, whatever its VRF (`published_ntc_ios_ip_interface_vrfs.txt`: none of
  25), so that read never gives membership for an unaddressed interface.
- Some published `show ip interface` samples are cut by their authors: a header with no
  address line. The parser refuses such a block; it is never read as "no address".
- Lines that mention a VPN table but are not the interface's own VRF exist
  (`Tunnel VPN Routing/Forwarding "X"`, `Downstream VPN Routing/Forwarding`).
- The genieparser table covers many IOS types converg had refused (`BDI`, `vasileft`,
  `vasiright`, `FastEthernet`, `Ethernet`, `Serial` with a `:N` channel). Four of its keys
  are other vendors' types and are not declared (`packs/ios_interfaces.py`, `EXCLUDED`).

## EtherChannel and LACP published samples (not lab captures)

Every file below is published third-party output, not a capture from our lab. The
names say so (`_published_`). They back the uncertified draft parsers in
`bindings/ios_lag.py` and `bindings/eos_lag.py` and nothing else. None may be used as
an admission's negative fixture. A LAG parser becomes certified only when it is re-run
byte for byte on a c8000v or cEOS capture with the envelope.

Fetched 2026-09-27 from pinned commits:

- Cisco Genie parser tests, `CiscoTestAutomation/genieparser` at
  `9a2df6a801c50bcf25e1ca49ffd82b2222da8695`, under
  `src/genie/libs/parser/iosxe/tests/<Parser>/cli/equal/`:
  https://github.com/CiscoTestAutomation/genieparser/tree/9a2df6a801c50bcf25e1ca49ffd82b2222da8695/src/genie/libs/parser/iosxe/tests
- Arista ANTA, `aristanetworks/anta` at `38cf3432de2394d1573b28a9afd187c4a85447ce`,
  `tests/units/anta_tests/test_interfaces.py`:
  https://github.com/aristanetworks/anta/blob/38cf3432de2394d1573b28a9afd187c4a85447ce/tests/units/anta_tests/test_interfaces.py
- NANOG 77 NRFU tutorial, `jeremyschulman/nanog77-nrfu-tutorial` at
  `43d5cfe488c3a231f03f979b47c3e61b021f2936`:
  https://github.com/jeremyschulman/nanog77-nrfu-tutorial/blob/43d5cfe488c3a231f03f979b47c3e61b021f2936/offline-demo/dev1-show-outputs/show-lacp-neighbor.json
- autonet-arista, `Connectria/autonet-arista` at
  `b088ca3fec49165062ec7e98e274a54274549791`,
  `autonet_arista/eos/tasks/tests/conftest.py`, fixture `test_eos_lags`:
  https://github.com/Connectria/autonet-arista/blob/b088ca3fec49165062ec7e98e274a54274549791/autonet_arista/eos/tasks/tests/conftest.py

| File | Command | Source | Form |
|---|---|---|---|
| `ios_etherchannel_summary_published_genie_csr1000v.txt` | `show etherchannel summary` | Genie `ShowEtherchannelSummary/golden_output_output.txt`, csr1000v | byte for byte |
| `ios_etherchannel_summary_published_genie_csr1000v_empty_group.txt` | `show etherchannel summary` | Genie `ShowEtherchannelSummary/golden_output_1_output.txt`, csr1000v | byte for byte |
| `ios_etherchannel_summary_published_genie_catalyst.txt` | `show etherchannel summary` | Genie `ShowEtherchannelSummary/golden_output_3_output.txt`, Catalyst | byte for byte |
| `ios_lacp_internal_published_genie_csr1000v.txt` | `show lacp internal` | Genie `ShowLacpInternal/golden_output_output.txt`, csr1000v | byte for byte |
| `ios_lacp_neighbor_detail_published_genie.txt` | `show lacp neighbor detail` | Genie `ShowLacpNeighborDetail/golden_output_output.txt`, platform not stated (prompt `Router`) | byte for byte |
| `ios_lacp_sys_id_published_genie_csr1000v.txt` | `show lacp sys-id` | Genie `ShowLacpSysId/golden_output_output.txt`, csr1000v | byte for byte |
| `eos_lacp_neighbor_published_nanog77.json` | `show lacp neighbor \| json` | NANOG 77 `show-lacp-neighbor.json`, real device output | byte for byte |
| `eos_lacp_interface_detailed_published_anta.json` | `show lacp interface detailed \| json` | ANTA `(VerifyLACPInterfacesStatus, "failure-not-bundled")` `eos_data[0]` | Python literal converted to JSON, key order kept, 4-space indent |
| `eos_lacp_interface_detailed_published_anta_trimmed.json` | `show lacp interface detailed \| json` | ANTA `(VerifyLACPInterfacesStatus, "success")` `eos_data[0]` | as above |
| `eos_port_channel_detailed_published_autonet.json` | `show port-channel detailed \| json` | autonet-arista `test_eos_lags` return value | as above |

What the samples carry that our own captures will not:

1. The Genie text files keep the prompt and command echo (and a leading blank line on
   most). Our captures remove the echo. The tests drop exactly the lines up to and
   including the echo, and check that the parsers refuse the files unedited.
2. `ios_lacp_neighbor_detail_published_genie.txt` was taken with
   `terminal exec prompt timestamp` on: it has `Load for five secs ...` and
   `Time source is NTP ...` lines. The parser refuses them; the tests remove those two
   lines only.
3. `ios_etherchannel_summary_published_genie_csr1000v.txt` ends with four lines after
   the table (`RU - L3 port-channel UP State`, `SU - L2 port-channel UP state`,
   `P/bndl -  Bundled`, `S/susp  - Suspended`). c8000v 17.06.05 prints the same four
   lines, byte for byte (`ios_etherchannel_summary_zero_groups.txt`, below). The
   parser reads them as a trailer that carries no value.
4. The router-form summary separates columns with tabs; the Catalyst form uses spaces,
   prints member states as letters (`P`, `D`, `s`), and wraps members onto continuation
   lines. The Catalyst sample prints `Number of channel-groups in use:` with no number.
5. The ANTA files are test data written for ANTA, not raw device output. The `success`
   entry names only six of the eight state bits (no `defaulted`, no `expired`); the EOS
   parser refuses it on purpose. The autonet file's inactive member carries only
   `reasonUnconfigured` and `timeBecameInactive`: no `lacpMode`, no `protocol`.
6. No published `show lacp sys-id | json` was found. EOS `lag.sys_id` has no parser until
   the step 0 capture.

## EOS BGP administrative shutdown, 2026-09-27 day 0

Copied byte for byte from `.work/lab-cert-2026-09-27/day0/`. The lab report
`.work/lanes/lab/day0-report.md`, item 3, identifies eos-01 and the comparison.
Command: `show ip bgp summary vrf default | json`. EOS 4.32.0F.
The peer is 10.100.253.1, local AS 65002 and remote AS 65001.

The local-shutdown capture prints `peerState: Idle` and
`peerStateIdleReason: Admin`. The remote-only shutdown prints `peerState: Active`
and no idle-reason key. The other peer stays Established in both captures.
These are summary-state fixtures; they do not certify the EOS epoch clock.

| Fixture | Source | SHA-256 |
|---|---|---|
| `eos_bgp_summary_admin_down.json` | `c-eos-local_0.txt` | `50f743e856a3aa15ab6b4cf23acc15b90d2d4f6250f9eabf0508216550c016f0` |
| `eos_bgp_summary_remote_shutdown.json` | `c-eos-remote2_0.txt` | `bedb8ad3e349176ac42ed1b5b1e9bc02f84f146fa21e84680893a68cd9077308` |
