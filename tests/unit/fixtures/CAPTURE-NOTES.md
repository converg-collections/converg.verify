# Capture notes

The original ten fixtures below are real device output from the `converg-lab` containerlab topology on the
lab host. Captured 2026-09-16, between 19:59 and 20:12 UTC.
Nothing here is hand written or hand edited.

Where a section names a source file for a fixture, that file is a raw capture kept
outside the repository with the lab records.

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

`ios_bgp_summary_established_1d.txt` is a byte-for-byte copy of the raw capture
`bgp-loopback-age-2026-09-24/captures/h24_022.txt`. Nothing was edited when
adding this fixture, including whitespace and trailing blank lines.

It was captured on ios-01 (Cisco c8000v, IOS-XE 17.06.05) in `converg-lab` on
the lab host, using `show bgp ipv4 unicast summary`. The UTC read bracket was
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
| `ios_ospf_neighbor_detail_1d.txt` | ios-01 | `show ip ospf neighbor detail` | `ospf-age-capture-2026-09-23/boundary_024.txt`, read bracket 2026-09-23T23:01:33.079101Z to 23:01:33.200215Z, uptime `1d00h` |
| `ios_ospf_neighbor_detail_4d.txt` | ios-01 | `show ip ospf neighbor detail` | `lab-cert-2026-09-27/ios-state-before.txt` lines 304 to 315, session of 2026-09-27 about 21:02 UTC, uptime `4d22h` |
| `ios_ospf_interface_dr.txt` | ios-01 | `show ip ospf interface` | same session, lines 317 to 342 |
| `eos_ospf_neighbor_detail_device_order.json` | eos-01 | `show ip ospf neighbor detail \| json` | `lab-cert-2026-09-27/eos-state-before.txt` lines 79 to 123, session of 2026-09-27 about 21:03 UTC |
| `eos_ospf_interface_bdr.json` | eos-01 | `show ip ospf interface \| json` | same session, lines 125 to 166 |

The 2026-09-27 sessions were read-only. The two sides agree: the IOS `4d22h`
uptime and the EOS `stateTime` 1790118069.36 (2026-09-22 23:01 UTC) name the same
adjacency start to within the one-hour grain.

The unit tests also build SYNTHETIC inputs from these captures (a pasted duplicate
block, cuts at every line, FULL edited to 2WAY, and similar). Each is made in the
test by one named edit of a real capture, and none is committed as a fixture.

## Day 0 OSPF captures, 2026-09-27

Ten fixtures from the lab certification run of 2026-09-27, all byte-for-byte copies of
raw files under `lab-cert-2026-09-27/day0/`. Nothing was edited, including trailing
spaces and the final newline.

Devices: ios-01 (Cisco c8000v, IOS-XE 17.06.05), eos-01 and eos-02 (cEOS 4.32.0F), in
`converg-lab` on the lab host. Method: a Paramiko interactive shell per device through a local
tunnel (127.0.0.1:46011 to 46013), `enable` first on cEOS, `terminal length 0`. The
capture helper removed the command echo line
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
(raw files under `o4-during/`), and `clear ip ospf neighbor *` on eos-01 at 23:19:57.80
(raw files under `o4b-during/`). The bursts read every device once a second for two minutes.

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
the day 0 certification run (raw files under `lab-cert-2026-09-27/`):
ios-01 (c8000v, IOS-XE 17.06.05) `show ip interface brief` from `step1/hello-ios.txt`, read at
21:45:21 UTC, and eos-01 (cEOS 4.32.0F) `show ip interface brief` from `r0-eos.txt`, read after
`show clock` printed 21:38:37 UTC. The run kept each command's echo and converted CRLF to LF;
the fixtures are the lines between the echo and the next prompt, byte for byte, trailing spaces
and the EOS trailing blank line included. They certify only the canonical spellings
`Loopback` (both platforms) and `Management` (EOS) in the interface name tables; no parser
reads them.

## EtherChannel summary with no channel group, c8000v, 2026-09-27

`ios_etherchannel_summary_zero_groups.txt` is real output from ios-01 (Cisco c8000v, IOS-XE
17.06.05) in `converg-lab` on the lab host. It is the read-only EtherChannel baseline, taken
by a platform probe at 2026-09-27T23:33:17+00:00 (raw file `probe/lag-ios-after.txt`). No channel group was configured. The probe only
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
LACP reads. Those need lab captures with a configured bundle.

## VRF captures, 2026-09-28

Real device output and real module results from the domain capture run of 2026-09-28
(raw files under `domain-captures-2026-09-28/vrf/`), copied byte for byte into
`vrf-captures-2026-09-28/` under the source file names. Each file name starts with the capture
session that produced it (`LI1` to `LI10` on IOS, `LE1` to `LE6` on EOS, `ios-pre` and
`eos-pre` before any change); the notes below name sessions that way. Nothing was edited: trailing spaces,
blank lines and the final newline are as the capture tool wrote them. Devices: ios-01, a Cisco
c8000v on IOS XE 17.06.05 (`show version | include Cisco IOS XE Software`), and eos-01, cEOS
4.32.0F (`Software image version: 4.32.0F-36401836.4320F (engineering build)`), in `converg-lab`
on the lab host. Run window 01:49 to 02:04 UTC; every change was removed and the
rest diff shows only the IOS `Last configuration change` line.

Method: a capture script, a Paramiko interactive shell
per device through a local tunnel, `enable` first on cEOS, `terminal length 0`. The tool removed
the command echo line and the trailing prompt and turned CRLF into LF; it changed nothing else.
The UTC bracket is the controller clock just before the send and when the prompt came back
(`index.tsv` beside the sources). The full byte streams are the `sessions/*.log` files named in
the last column; they stay with the raw files.

| File | Device | Command | Platform | UTC read bracket | Session stream |
|---|---|---|---|---|---|
| `eos-pre__eos__004__LE0-01-show-vrf-json.txt` | eos-01 | `show vrf \| json` | cEOS 4.32.0F | 01:57:52.259375 to 01:57:52.530974 | `eos-pre.log` |
| `eos-pre__eos__009__LE0-06-show-ip-route-vrf-cv-a-connected-json.txt` | eos-01 | `show ip route vrf CV_A connected \| json` | cEOS 4.32.0F | 01:57:53.620276 to 01:57:53.891570 | `eos-pre.log` |
| `eos-pre__eos__018__LE0-15-show-ipv6-route-vrf-cv-a-connected-json.txt` | eos-01 | `show ipv6 route vrf CV_A connected \| json` | cEOS 4.32.0F | 01:57:56.130379 to 01:57:56.401501 | `eos-pre.log` |
| `ios-pre__ios__005__LI0-02-show-vrf-detail.txt` | ios-01 | `show vrf detail` | c8000v IOS XE 17.06.05 | 01:49:34.712074 to 01:49:34.983420 | `ios-pre.log` |
| `ios-pre__ios__011__LI0-08-show-ip-route-vrf-cv-a-connected.txt` | ios-01 | `show ip route vrf CV_A connected` | c8000v IOS XE 17.06.05 | 01:49:36.345047 to 01:49:36.616552 | `ios-pre.log` |
| `ios-pre__ios__014__LI0-11-show-ipv6-route-vrf-cv-a-connected.txt` | ios-01 | `show ipv6 route vrf CV_A connected` | c8000v IOS XE 17.06.05 | 01:49:37.162067 to 01:49:37.433472 | `ios-pre.log` |
| `LE1__eos__003__LE1-vrf-r000-1-show-vrf-json.txt` | eos-01 | `show vrf \| json` | cEOS 4.32.0F | 01:58:01.943026 to 01:58:02.214551 | `LE1-eos.log` |
| `LE1__eos__045__LE1-settle-t01-show-ip-route-vrf-cv-a-connected-json.txt` | eos-01 | `show ip route vrf CV_A connected \| json` | cEOS 4.32.0F | 01:58:24.847884 to 01:58:25.119204 | `LE1-eos.log` |
| `LE1__eos__059__LE1-01-show-vrf-json.txt` | eos-01 | `show vrf \| json` | cEOS 4.32.0F | 01:59:24.393390 to 01:59:24.664996 | `LE1-eos.log` |
| `LE1__eos__060__LE1-02-show-vrf.txt` | eos-01 | `show vrf` | cEOS 4.32.0F | 01:59:24.665736 to 01:59:24.937073 | `LE1-eos.log` |
| `LE1__eos__064__LE1-06-show-ip-route-vrf-cv-a-connected-json.txt` | eos-01 | `show ip route vrf CV_A connected \| json` | cEOS 4.32.0F | 01:59:25.874890 to 01:59:26.146372 | `LE1-eos.log` |
| `LE1__eos__067__LE1-09-show-ip-route-vrf-all-connected-json.txt` | eos-01 | `show ip route vrf all connected \| json` | cEOS 4.32.0F | 01:59:26.690941 to 01:59:26.962542 | `LE1-eos.log` |
| `LE1__eos__072__LE1-14-show-ip-interface-json.txt` | eos-01 | `show ip interface \| json` | cEOS 4.32.0F | 01:59:28.052873 to 01:59:28.324497 | `LE1-eos.log` |
| `LE1__eos__073__LE1-15-show-ipv6-route-vrf-cv-a-connected-json.txt` | eos-01 | `show ipv6 route vrf CV_A connected \| json` | cEOS 4.32.0F | 01:59:28.325185 to 01:59:28.596610 | `LE1-eos.log` |
| `LE2__eos__059__LE2-01-show-vrf-json.txt` | eos-01 | `show vrf \| json` | cEOS 4.32.0F | 02:00:34.364964 to 02:00:34.638508 | `LE2-eos.log` |
| `LE2__eos__062__LE2-04-show-running-config-section-vrf.txt` | eos-01 | `show running-config section vrf` | cEOS 4.32.0F | 02:00:35.183825 to 02:00:35.545780 | `LE2-eos.log` |
| `LE2__eos__064__LE2-06-show-ip-route-vrf-cv-a-connected-json.txt` | eos-01 | `show ip route vrf CV_A connected \| json` | cEOS 4.32.0F | 02:00:35.818953 to 02:00:36.090493 | `LE2-eos.log` |
| `LE3__eos__003__LE3-01-show-vrf-json.txt` | eos-01 | `show vrf \| json` | cEOS 4.32.0F | 02:00:53.038317 to 02:00:53.309886 | `LE3-eos.log` |
| `LE4__eos__022__LE4-down-06-show-ip-route-vrf-cv-a-connected-json.txt` | eos-01 | `show ip route vrf CV_A connected \| json` | cEOS 4.32.0F | 02:02:04.692204 to 02:02:04.963725 | `LE4-eos.log` |
| `LE6__eos__002__LE6-00-show-vrf-json.txt` | eos-01 | `show vrf \| json` | cEOS 4.32.0F | 02:03:32.901357 to 02:03:33.173089 | `LE6-eos.log` |
| `LI10__ios__002__LI10-00-show-ip-vrf-interfaces.txt` | ios-01 | `show ip vrf interfaces` | c8000v IOS XE 17.06.05 | 01:55:30.592469 to 01:55:30.863957 | `LI10-ios.log` |
| `LI10__ios__003__LI10-01-show-ip-interface-brief.txt` | ios-01 | `show ip interface brief` | c8000v IOS XE 17.06.05 | 01:55:30.864723 to 01:55:31.136009 | `LI10-ios.log` |
| `LI10__ios__006__LI10-reverted-01-show-ip-vrf-interfaces.txt` | ios-01 | `show ip vrf interfaces` | c8000v IOS XE 17.06.05 | 01:55:32.525218 to 01:55:32.826725 | `LI10-ios.log` |
| `LI1__ios__003__LI1-settle-t01-show-ip-route-vrf-cv-a-connected.txt` | ios-01 | `show ip route vrf CV_A connected` | c8000v IOS XE 17.06.05 | 01:49:49.676066 to 01:49:49.947686 | `LI1-ios.log` |
| `LI1__ios__018__LI1-02-show-vrf-detail.txt` | ios-01 | `show vrf detail` | c8000v IOS XE 17.06.05 | 01:50:49.491512 to 01:50:49.763055 | `LI1-ios.log` |
| `LI1__ios__020__LI1-04-show-ip-vrf-interfaces.txt` | ios-01 | `show ip vrf interfaces` | c8000v IOS XE 17.06.05 | 01:50:50.035779 to 01:50:50.337367 | `LI1-ios.log` |
| `LI1__ios__024__LI1-08-show-ip-route-vrf-cv-a-connected.txt` | ios-01 | `show ip route vrf CV_A connected` | c8000v IOS XE 17.06.05 | 01:50:51.154776 to 01:50:51.426323 | `LI1-ios.log` |
| `LI1__ios__036__LI1-extra-01-show-vrf-detail-cv-c.txt` | ios-01 | `show vrf detail CV_C` | c8000v IOS XE 17.06.05 | 01:50:54.510751 to 01:50:54.782061 | `LI1-ios.log` |
| `LI3__ios__024__LI3-down-08-show-ip-route-vrf-cv-a-connected.txt` | ios-01 | `show ip route vrf CV_A connected` | c8000v IOS XE 17.06.05 | 01:52:21.242146 to 01:52:21.513343 | `LI3-ios.log` |
| `LI4__ios__004__LI4-a-02-show-vrf-detail.txt` | ios-01 | `show vrf detail` | c8000v IOS XE 17.06.05 | 01:53:33.607698 to 01:53:33.879266 | `LI4-ios.log` |
| `LI4__ios__006__LI4-a-04-show-ip-vrf-interfaces.txt` | ios-01 | `show ip vrf interfaces` | c8000v IOS XE 17.06.05 | 01:53:34.182693 to 01:53:34.454067 | `LI4-ios.log` |
| `LI4__ios__015__LI4-a-13-show-ip-interface-brief.txt` | ios-01 | `show ip interface brief` | c8000v IOS XE 17.06.05 | 01:53:36.661791 to 01:53:36.933345 | `LI4-ios.log` |
| `LI4__ios__018__LI4-a-16-show-ip-interface.txt` | ios-01 | `show ip interface` | c8000v IOS XE 17.06.05 | 01:53:37.478797 to 01:53:37.780266 | `LI4-ios.log` |
| `LI4__ios__019__LI4-a-17-show-ipv6-interface.txt` | ios-01 | `show ipv6 interface` | c8000v IOS XE 17.06.05 | 01:53:37.781085 to 01:53:38.052334 | `LI4-ios.log` |
| `LI5__ios__002__LI5-a-vrf-detail-CV_A.txt` | ios-01 | `show vrf detail CV_A` | c8000v IOS XE 17.06.05 | 01:53:50.809389 to 01:53:51.080862 | `LI5-ios.log` |
| `LI5__ios__003__LI5-b-00-show-vrf-detail-cv-a.txt` | ios-01 | `show vrf detail CV_A` | c8000v IOS XE 17.06.05 | 01:53:52.530049 to 01:53:52.801592 | `LI5-ios.log` |
| `LI5__ios__004__LI5-b-01-show-ipv6-route-vrf-cv-a-connected.txt` | ios-01 | `show ipv6 route vrf CV_A connected` | c8000v IOS XE 17.06.05 | 01:53:52.802357 to 01:53:53.073875 | `LI5-ios.log` |
| `LI5__ios__006__LI5-c-00-show-vrf-detail-cv-a.txt` | ios-01 | `show vrf detail CV_A` | c8000v IOS XE 17.06.05 | 01:53:55.278816 to 01:53:55.550007 | `LI5-ios.log` |
| `LI5__ios__007__LI5-c-01-show-running-config-vrf-cv-a.txt` | ios-01 | `show running-config vrf CV_A` | c8000v IOS XE 17.06.05 | 01:53:55.550753 to 01:53:55.822006 | `LI5-ios.log` |
| `LI6__ios__002__LI6-00-show-vrf-detail-cv-a.txt` | ios-01 | `show vrf detail CV_A` | c8000v IOS XE 17.06.05 | 01:54:09.360083 to 01:54:09.631576 | `LI6-ios.log` |
| `LI6__ios__003__LI6-01-show-running-config-vrf-cv-a.txt` | ios-01 | `show running-config vrf CV_A` | c8000v IOS XE 17.06.05 | 01:54:09.632302 to 01:54:09.903835 | `LI6-ios.log` |
| `LI7del__ios__002__LI7del-before-vrf-detail.txt` | ios-01 | `show vrf detail` | c8000v IOS XE 17.06.05 | 01:55:36.156227 to 01:55:36.427862 | `LI7del-ios.log` |
| `LI7del__ios__006__LI7del-r001-1-show-vrf-detail.txt` | ios-01 | `show vrf detail` | c8000v IOS XE 17.06.05 | 01:55:38.575660 to 01:55:38.876992 | `LI7del-ios.log` |
| `LI7del__ios__014__LI7del-r005-1-show-vrf-detail.txt` | ios-01 | `show vrf detail` | c8000v IOS XE 17.06.05 | 01:55:42.576591 to 01:55:42.847990 | `LI7del-ios.log` |
| `LI7del__ios__064__LI7del-r030-1-show-vrf-detail.txt` | ios-01 | `show vrf detail` | c8000v IOS XE 17.06.05 | 01:56:07.579729 to 01:56:07.850968 | `LI7del-ios.log` |
| `LI8-0__ios__004__ios_vrf_address_family-replaced-CV_A-iread-02-show-vrf-detail.txt` | ios-01 | `show vrf detail` | c8000v IOS XE 17.06.05 | 01:54:29.062322 to 01:54:29.333857 | `LI8-0-ios.log` |
| `LI8-0__ios__008__ios_vrf_address_family-replaced-CV_A-iread-06-show-running-config-vrf.txt` | ios-01 | `show running-config vrf` | c8000v IOS XE 17.06.05 | 01:54:30.151189 to 01:54:30.422453 | `LI8-0-ios.log` |
| `LI8-1__ios__004__ios_vrf_global-merged-both-rt-iread-02-show-vrf-detail.txt` | ios-01 | `show vrf detail` | c8000v IOS XE 17.06.05 | 01:54:47.123923 to 01:54:47.395144 | `LI8-1-ios.log` |
| `LI8-1__ios__008__ios_vrf_global-merged-both-rt-iread-06-show-running-config-vrf.txt` | ios-01 | `show running-config vrf` | c8000v IOS XE 17.06.05 | 01:54:48.212184 to 01:54:48.483696 | `LI8-1-ios.log` |
| `LI8-2__ios__004__ios_vrf_address_family-merged-bare-ipv6-multicast-iread-02-show-vrf-detail.txt` | ios-01 | `show vrf detail` | c8000v IOS XE 17.06.05 | 01:55:04.127640 to 01:55:04.399091 | `LI8-2-ios.log` |
| `LI8-3__ios__004__ios_vrf_address_family-deleted-CV_B-iread-02-show-vrf-detail.txt` | ios-01 | `show vrf detail` | c8000v IOS XE 17.06.05 | 01:55:21.663921 to 01:55:21.935772 | `LI8-3-ios.log` |

Module results, the registered result of one `ansible-playbook` run each from the lab controller
(`network_cli`; the results carry the warning that it fell back to paramiko). The playbooks stay
beside the sources in `ansible/`. The bracket is the run's start and end:

| File | Device | Command | UTC run bracket |
|---|---|---|---|
| `LE6__eos_vrf_global-merged-CV_C.result.json` | eos-01 | `ansible-playbook LE6__eos_vrf_global-merged-CV_C.yml` | 02:03:21.037180 to 02:03:29.595435 |
| `LI8-0__ios_vrf_address_family-replaced-CV_A.result.json` | ios-01 | `ansible-playbook LI8-0__ios_vrf_address_family-replaced-CV_A.yml` | 01:54:15.194713 to 01:54:25.633962 |
| `LI8-1__ios_vrf_global-merged-both-rt.result.json` | ios-01 | `ansible-playbook LI8-1__ios_vrf_global-merged-both-rt.yml` | 01:54:34.222038 to 01:54:43.808811 |
| `LI8-2__ios_vrf_address_family-merged-bare-ipv6-multicast.result.json` | ios-01 | `ansible-playbook LI8-2__ios_vrf_address_family-merged-bare-ipv6-multicast.yml` | 01:54:52.339075 to 01:55:00.857978 |
| `LI8-3__ios_vrf_address_family-deleted-CV_B.result.json` | ios-01 | `ansible-playbook LI8-3__ios_vrf_address_family-deleted-CV_B.yml` | 01:55:09.343807 to 01:55:18.302722 |

`config-log.txt` is the capture tool's configuration transcript (`config-log.md` in the source
directory, renamed to `.txt` only): every configuration block sent, with its UTC bracket and each
line the device answered, echoes and prompts included as the device printed them. It is the
source of the device notes: `vrf forwarding` on an addressed interface removes its IPv4 and
IPv6 addresses (`% Interface Loopback102 IPv4 disabled and address(es) removed due to
disabling VRF CV_B`, `LI4`; EOS `! Interface Loopback102 IP address 10.202.2.1 removed due to
enabling VRF CV_B`, `LE5`); an address on a member of a VRF with no IPv4 family is refused
(`%Loopback102 is linked to a VRF. Enable IPv4 on that VRF first.`, `LI4`); an RD change is
refused (`% Do "no rd 65001:101" first, ...`, `LI7rd`); deleting a VRF removes the addresses of
every member (`% IPv4 and IPv6 addresses from all interfaces in VRF CV_B have been removed`,
`LI7del`); EOS accepts `rd` under `vrf instance` with a deprecation note and no `%` (`LE3`).

What these captures certify, by parser. Every capture of a declared read in the run parses
(242 files, plus 6 in the Vxlan capture below); the committed ones are the tested subset:

- `ios_vrf.parse_detail` (`show vrf detail`): all four families printed for every VRF;
  `clab-mgmt` as an ordinary VRF; one import route-map slot per family (`LI5`); effective
  route targets with VRF-level inheritance only into families without their own (`LI6`,
  `LI8-0`); `; being deleted` on the VRF and family lines with the `* Being deleted` footer
  (`LI7del`); the end states of the four IOS module runs (`LI8-0` to `LI8-3`).
- `ios_vrf.parse_interfaces` (`show ip vrf interfaces`): `vl1` (vasileft1) `unassigned` in a
  VRF (`LI10`); a member of a VRF with no IPv4 family is not listed (`LI4`).
- `ios_vrf.parse_connected` and `parse_connected6`: routes present one second after the change
  (`LI1`); the empty table with the member shut (`LI3`); the missing-table lines `% IP routing
  table vrf CV_A does not exist` and `% IPv6 routing table CV_A does not exist` (`ios-pre`).
- `ios_vrf.parse_ip_interface` and `parse_ipv6_interface`: the VPN line for `clab-mgmt` and
  `CV_A`, `Internet protocol processing disabled` with no VPN line, and IPv6 listing only
  interfaces with IPv6 (`LI4`).
- `eos_vrf.parse_table`: `vrfState` `up` from the first read after `vrf instance` (`LE1`),
  `routingState` `down` then `up` (`LE1`, `LE2`), RD under `vrf instance` (`LE3`), and no VRF
  after a module run that sent nothing (`LE6`).
- `eos_vrf.parse_interfaces`, `parse_connected`, `parse_connected6`: the per-interface `vrf`
  key (`LE1`); `routingDisabled` true with the connected route present, then false (`LE1`,
  `LE2`); the empty table (`LE4`); the `errors` form for a missing table, IPv4 and IPv6
  (`eos-pre`).
- Interface names: `Gi1`, `Lo101`, `vl1` beside `GigabitEthernet1`, `Loopback101`,
  `vasileft1` in one IOS session (`LI10`); `Et1`, `Lo101`, `Ma0` beside the JSON names in one
  EOS session (`LE1`).
- `ios_vrf.parse_config` and `eos_vrf.parse_config` (`vrf.config`): the five configuration
  captures in the wide form (`show running-config vrf CV_A` in `LI5-c-01` and `LI6-01`,
  `show running-config vrf` in `LI8-0` and `LI8-1`, `show running-config section vrf` in
  `LE2-04`). They print the VRF definition blocks verbatim, so they certify the block grammar
  and these line forms: IOS `vrf definition NAME`, `description TEXT`, `rd X:Y`, VRF-level
  `route-target export X:Y` (`LI6-01`, `LI8-0`, `LI8-1`), `address-family ipv4`,
  `address-family ipv6`, family-level `route-target export X:Y` and `route-target import X:Y`
  and `import ipv4 unicast map NAME` (`LI5-c-01`, `LI6-01`), `exit-address-family` and the
  ` !` separators; EOS `vrf instance NAME` and `description TEXT` (`LE2-04`). They also print
  member interface blocks, `ip route vrf` lines and the `Building configuration...` header, which
  the parsers drop. The narrow commands the read sends (`show running-config | section ^vrf
  definition`, `show running-config section ^vrf instance`) are not captured yet (lab capture
  V5).

SYNTHETIC inputs for `vrf.config`, in `vrf_config/` with `provenance.json` (source file,
both SHA-256 values, every line added or replaced). They are test inputs, not device output,
and retire no capture:

- `ios_planted.txt`: `LI8-0` (`...-iread-06-show-running-config-vrf.txt`) with CV_A's
  description replaced by `PLANTED3`, `ip ospf message-digest-key 1 md5 PLANTED1` and
  `standby 1 authentication PLANTED5` added to the Loopback101 block, `vpn id PLANTED4:1` and
  `future-vrf-option r7Qz2Kp9Lx4W` added to CV_B, and a `router bgp 65000` block with
  `neighbor 10.9.9.9 password 7 PLANTED2` added before `end`. The A1 planted-secret input.
- `eos_planted.txt`: `LE2-04` with the same plants: CV_A's description replaced, the two
  unknown lines added to CV_A, the two interface lines added to Loopback101, and a
  `router bgp 65000` block appended.

## EOS IPv6 connected route in a VRF, 2026-10-07

Real cEOS 4.32.0F output from eos-01 in `converg-lab`, copied byte for byte into
`vrf-captures-2026-10-07/` from `lab-cert-2026-09-27/post/` (hashes in that directory's
`provenance.json`). The change put Loopback101 in `vrf instance CV_A` with `ip address
10.202.1.1/24` and `ipv6 address 2001:db8:202:1::1/64` (`vr2-a-apply.txt`), read, then enabled
`ip routing vrf CV_A` and `ipv6 unicast-routing vrf CV_A` (`vr2-b-apply.txt`, 01:11:48 to
01:11:52 UTC) and read again after 1 second and after 40 seconds. No `%` line in either apply.
The UTC bracket is the controller clock around each command (`*_timing.tsv` beside the sources).

| File | Device | Command | Platform | UTC read bracket | Source |
|---|---|---|---|---|---|
| `vr2-a_0.txt` | eos-01 | `show ipv6 route vrf CV_A connected \| json` | cEOS 4.32.0F | 01:11:47.701182 to 01:11:47.862451 | `post/vr2-a_0.txt` |
| `vr2-b1_0.txt` | eos-01 | `show ipv6 route vrf CV_A connected \| json` | cEOS 4.32.0F | 01:11:55.628959 to 01:11:55.749930 | `post/vr2-b1_0.txt` |
| `vr2-b40_0.txt` | eos-01 | `show ipv6 route vrf CV_A connected \| json` | cEOS 4.32.0F | 01:12:39.268221 to 01:12:39.389801 | `post/vr2-b40_0.txt` |

What they certify: `eos_vrf.parse_connected6` route records. With IPv6 routing off the table
prints `routingDisabled: true` and still lists `2001:db8:202:1::/64` as `connected` via
Loopback101 (`vr2-a`); with it on, `routingDisabled: false` and the same route (`vr2-b1`,
`vr2-b40`, byte identical). The registered `vrf.connected6` read keeps the route either way, so
the `vrf_interface.routed` decoder credits Loopback101 in both.

## vEOS Vxlan capture, 2026-09-28

Real output from `converg-veos-probe` on the lab host (vEOS-lab 4.36.1F, `4.36.1F-48405728.4361F`),
copied byte for byte into `veos-vxlan-2026-09-28/` from raw files under
`acl-eos-captures-2026-09-28/vxlan/`, keeping the state directory. Method: a capture script, a
Paramiko
interactive shell, `enable`, `terminal length 0`, echo and trailing prompt removed, CRLF to LF,
nothing else changed; the bracket is from `timing.tsv` beside each state. Configuration applied
between `pre` and `applied` (`steps/VX-apply.txt`): `interface Loopback0` with `ip address
192.0.2.100/32`, `vrf instance CV_V`, `interface Vxlan1` with `vxlan source-interface Loopback0`
and `vxlan vrf CV_V vni 5000`; all removed afterwards, and the restore check shows `show
running-config` byte-identical to the prior state.

| File | Device | Command | Platform | UTC read bracket |
|---|---|---|---|---|
| `applied/rc-section-interface-anchored.txt` | converg-veos-probe | `show running-config section ^interface` | vEOS-lab 4.36.1F | 01:43:25.402201 to 01:43:25.753055 |
| `applied/show-interfaces-vxlan1.json` | converg-veos-probe | `show interfaces Vxlan1 \| json` | vEOS-lab 4.36.1F | 01:43:22.587617 to 01:43:22.938612 |
| `applied/show-interfaces-vxlan1.txt` | converg-veos-probe | `show interfaces Vxlan1` | vEOS-lab 4.36.1F | 01:43:22.236017 to 01:43:22.586873 |
| `applied/show-ip-interface.json` | converg-veos-probe | `show ip interface \| json` | vEOS-lab 4.36.1F | 01:43:22.939312 to 01:43:23.290167 |
| `applied/show-vrf.json` | converg-veos-probe | `show vrf \| json` | vEOS-lab 4.36.1F | 01:43:23.643093 to 01:43:23.993941 |
| `applied/show-vrf.txt` | converg-veos-probe | `show vrf` | vEOS-lab 4.36.1F | 01:43:23.994763 to 01:43:24.345564 |
| `applied/show-vxlan-vni.txt` | converg-veos-probe | `show vxlan vni` | vEOS-lab 4.36.1F | 01:43:25.753698 to 01:43:26.104525 |
| `pre/show-interfaces-vxlan1.json` | converg-veos-probe | `show interfaces Vxlan1 \| json` | vEOS-lab 4.36.1F | 01:43:09.139454 to 01:43:09.490324 |

What it certifies: the EOS interface table entry `Vxlan` (canonical `Vxlan1` in `show interfaces
Vxlan1 | json`, `show interfaces Vxlan1` and the configuration block; no read prints a short form,
so `Vx` stays uncertified); `Vl4097` in `show vrf` text beside `Vlan4097` in `show vrf | json`
(the EOS `Vl` abbreviation, on vEOS 4.36.1F); a VRF bound to a VNI lists its dynamic VLAN, never
`Vxlan1`, in `show vrf | json` and `show ip interface | json`; `parse_table` and
`parse_interfaces` on vEOS 4.36.1F. `pre/show-interfaces-vxlan1.json` is the device's answer
before `interface Vxlan1` existed (`% Interface does not exist`); no parser reads it.

## Published VRF samples, 2026-09-27

Every file named `published_*.txt` or `published_*.json` is a **published third-party
sample, not a device capture from `converg-lab`**. No converg session produced them. They
back the uncertified VRF draft parsers (`bindings/ios_vrf.py`, `bindings/eos_vrf.py`) only.
They certify nothing, and none of them may ever be an admission's negative fixture
(`test_vrf_fields.py` checks this). A VRF parser becomes certified only when it is re-run
byte for byte on a lab capture with the envelope.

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
  interface name table reads `vl` as vasileft and `Vl` as Vlan.
- `show ip vrf interfaces` prints a member with no IPv4 address as `unassigned`
  (ntc-templates sample) and prints no prefix length.
- `show vrf detail` does not always print all four address families
  (`published_genie_ios_vrf_detail_1.txt` prints one).
- EOS `show vrf | json` uses `routingState` `up`/`down` and `vrfState` `up`, prints an unset
  RD as the empty string, and has no description field.
- An EOS connected route's via has only `interface`.

Added 2026-09-28:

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
6. No published `show lacp sys-id | json` was found. The EOS `lag.sys_id` parser was
   written from the lab captures below.

Since 2026-09-28 these samples are second fixtures only. The lab captures below certify the
parsers on c8000v 17.06.05 and cEOS 4.32.0F. `show lacp neighbor | json`, the command of the
NANOG 77 sample, no longer exists on cEOS 4.32; the peer read parses the same member shape.

## EtherChannel and LACP lab captures, 2026-09-28

Every file in the table below is real device output from `converg-lab` on the lab host,
taken during the domain capture window of 2026-09-28 (00:51 to 02:22 UTC): ios-01 is a Cisco
c8000v on IOS XE 17.06.05, eos-01 is Arista cEOS 4.32.0F. The last two rows are from the
vEOS-lab 4.36.1F probe (`veos-probe`, one Ethernet pair with no peer) of the same day.

Method, as for the original fixtures above: a Paramiko interactive shell, `terminal length 0`
(and `enable` first on EOS), the full session stream kept, then the command echo and the
trailing prompt removed and CRLF converted to LF. Nothing inside the output was touched. Each
fixture is a byte-for-byte copy of the raw source file kept with the lab records; the SHA-256
column is of the fixture, and `test_lag_fields.py` checks it. The UTC bracket is the controller clock from the send to the returned prompt, from the capture index
(`domain-captures-2026-09-28/lag/index.tsv`). The vEOS rows have no per-command index: they are
from session 06 of the probe, which started at 00:29:59 UTC; session 07 started at 00:30:30.
`ios_etherchannel_help.txt` is a context help capture (`show etherchannel ?`, then Ctrl-U):
it is the raw stream, echo and prompt included.

Four files are 0 bytes. With no LACP group c8000v prints nothing at all for `show lacp
internal`, `show lacp internal detail`, `show lacp neighbor detail` and `show lacp counters`,
and nothing for `show interfaces GigabitEthernet3 etherchannel` on a member.

| File | Raw source file | Device | Command | UTC 2026-09-28 | Platform | State | SHA-256 |
|---|---|---|---|---|---|---|---|
| `ios_etherchannel_summary_no_groups.txt` | `domain-captures-2026-09-28/lag/captures/s1a__ios__003__s1a-full-01-show-etherchannel-summary.txt` | ios-01 | `show etherchannel summary` | 00:55:57.535176 to 00:55:57.806381 | IOS XE 17.06.05 | after the IOS module run: Port-channel5 absent, both channel-group lines dropped | `6956b750528915125e609640b3723beb3049249e2a7c430090770651582a8bf8` |
| `ios_etherchannel_summary_empty_group.txt` | `domain-captures-2026-09-28/lag/captures/s1a2__ios__003__s1a2-po5-created-01-show-etherchannel-summary.txt` | ios-01 | `show etherchannel summary` | 00:57:14.174212 to 00:57:14.445506 | IOS XE 17.06.05 | Port-channel5 created, no member: `RD`, no protocol | `15a9ff3b07228c85a6c6792a4cf184606521501a5af6273cdd05756a95d6c773` |
| `ios_etherchannel_summary_bndl_susp.txt` | `domain-captures-2026-09-28/lag/captures/s2__ios__108__s2-t30-full-01-show-etherchannel-summary.txt` | ios-01 | `show etherchannel summary` | 01:02:22.853478 to 01:02:23.124565 | IOS XE 17.06.05 | Gi3 `bndl`, Gi4 `susp` (key mismatch) | `e5d9aa0915d3f95cdc75396baa1ae840bde3e9d32e6130e78cbc6fde8e06b3dd` |
| `ios_etherchannel_summary_down.txt` | `domain-captures-2026-09-28/lag/captures/s2c2__ios__003__s2c2-fast-r000-1-show-etherchannel-summary.txt` | ios-01 | `show etherchannel summary` | 01:19:38.842801 to 01:19:39.144189 | IOS XE 17.06.05 | Gi4 `D` (passive facing passive) | `ac0f8042e157c28ebeb7a5b2c9d50756ac9585c9705155e3a5ef650dc7c8e976` |
| `ios_etherchannel_summary_hot_standby.txt` | `domain-captures-2026-09-28/lag/captures/s5-4__ios__003__s5-4-after-full-01-show-etherchannel-summary.txt` | ios-01 | `show etherchannel summary` | 01:34:07.363191 to 01:34:07.634222 | IOS XE 17.06.05 | `lacp max-bundle 1`: Gi3 `hot-sby`, Gi4 `bndl` | `94a524a78ea1dcd90beb8f9b3e05a2037d67364c3832406f4f78a474a5fb8025` |
| `ios_etherchannel_summary_expired_susp.txt` | `domain-captures-2026-09-28/lag/captures/s4b__ios__073__s4b1-ios-r017-3-show-etherchannel-summary.txt` | ios-01 | `show etherchannel summary` | 01:24:35.540563 to 01:24:35.811731 | IOS XE 17.06.05 | Gi4 `susp` about 88 s after its partner fell silent | `e5d9aa0915d3f95cdc75396baa1ae840bde3e9d32e6130e78cbc6fde8e06b3dd` |
| `ios_lacp_internal_detail.txt` | `domain-captures-2026-09-28/lag/captures/s2__ios__111__s2-t30-full-04-show-lacp-internal-detail.txt` | ios-01 | `show lacp internal detail` | 01:02:23.670355 to 01:02:23.971672 | IOS XE 17.06.05 | Gi3 `SA` 0x3D, Gi4 `FA` 0xF | `4632a7fc9fc5db83cb1704189fa6fad66dc319f6dfa4d1b619c6c87890649eab` |
| `ios_lacp_internal_plain.txt` | `domain-captures-2026-09-28/lag/captures/s2__ios__110__s2-t30-full-03-show-lacp-internal.txt` | ios-01 | `show lacp internal` | 01:02:23.397368 to 01:02:23.669412 | IOS XE 17.06.05 | same round as `ios_lacp_internal_detail.txt`, plain form | `b9fdbb47310e7e73371fbd426003aa55c8f78cda454fb1771b6514cfeaf19b2c` |
| `ios_lacp_internal_plain_passive.txt` | `domain-captures-2026-09-28/lag/captures/s5-2__ios__005__s5-2-after-full-03-show-lacp-internal.txt` | ios-01 | `show lacp internal` | 01:32:29.670954 to 01:32:29.942160 | IOS XE 17.06.05 | plain form, Gi4 `SP` 0x3C, port priority 100 | `a57d3abe1a24a430848bc8e9f76c3c47fcaf2492770867cc4968df63255d60a8` |
| `ios_lacp_internal_empty.txt` | `domain-captures-2026-09-28/lag/captures/pre__ios__009__s0-full-05-show-lacp-internal.txt` | ios-01 | `show lacp internal` | 00:54:09.917356 to 00:54:10.188450 | IOS XE 17.06.05 | no LACP group: empty output (0 bytes) | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| `ios_lacp_internal_detail_empty.txt` | `domain-captures-2026-09-28/lag/captures/s7__ios__007__s7-rest-full-04-show-lacp-internal-detail.txt` | ios-01 | `show lacp internal detail` | 01:37:54.428517 to 01:37:54.699538 | IOS XE 17.06.05 | no LACP group after removal: empty output (0 bytes) | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| `ios_lacp_neighbor_detail.txt` | `domain-captures-2026-09-28/lag/captures/s1b__ios__164__s1b-t60-full-07-show-lacp-neighbor-detail.txt` | ios-01 | `show lacp neighbor detail` | 00:59:07.103546 to 00:59:07.374728 | IOS XE 17.06.05 | two partners `SA` 0x3D; five decode values under four headings | `f8754df802e79e85d586fdb26ba15a25787f821c747fee7369a1add68378437c` |
| `ios_lacp_neighbor_detail_partner_cleared.txt` | `domain-captures-2026-09-28/lag/captures/s4b__ios__072__s4b1-ios-r017-2-show-lacp-neighbor-detail.txt` | ios-01 | `show lacp neighbor detail` | 01:24:35.269040 to 01:24:35.539947 | IOS XE 17.06.05 | Gi4 partner cleared to `00000,0000.0000.0000`, Age 98s | `6ac460490cb249d90d19ef43f0e4b9ad13a8f30790b1bde4f1f531226c861d68` |
| `ios_lacp_neighbor_detail_fast_priority.txt` | `domain-captures-2026-09-28/lag/captures/s5-5__ios__009__s5-5-after-full-07-show-lacp-neighbor-detail.txt` | ios-01 | `show lacp neighbor detail` | 01:34:57.726396 to 01:34:57.997510 | IOS XE 17.06.05 | partner system priority `00200,`, partner `FA` | `4df55b3bc234246569647afb9d30795cccafe9abfb8fb61242933589a311b0c4` |
| `ios_lacp_neighbor_detail_empty.txt` | `domain-captures-2026-09-28/lag/captures/pre__ios__011__s0-full-07-show-lacp-neighbor-detail.txt` | ios-01 | `show lacp neighbor detail` | 00:54:10.460677 to 00:54:10.731850 | IOS XE 17.06.05 | no LACP group: empty output (0 bytes) | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| `ios_lacp_sys_id_default.txt` | `domain-captures-2026-09-28/lag/captures/pre__ios__012__s0-full-08-show-lacp-sys-id.txt` | ios-01 | `show lacp sys-id` | 00:54:10.732452 to 00:54:11.003646 | IOS XE 17.06.05 | default priority 32768 | `d5759e360ee5d3cee65a457c2cea2150bb162907b42cf2e5dace35eef472da9e` |
| `ios_lacp_sys_id_priority_100.txt` | `domain-captures-2026-09-28/lag/captures/s5-1__ios__011__s5-1-after-full-09-show-lacp-sys-id.txt` | ios-01 | `show lacp sys-id` | 01:31:42.526584 to 01:31:42.797619 | IOS XE 17.06.05 | `lacp system-priority 100` | `32010af49051569a984cb0f785b64886973bcd868fa788f2ca65127acb5e4bd4` |
| `ios_lacp_counters.txt` | `domain-captures-2026-09-28/lag/captures/s2__ios__117__s2-t30-full-10-show-lacp-counters.txt` | ios-01 | `show lacp counters` | 01:02:25.422216 to 01:02:25.723472 | IOS XE 17.06.05 | all-groups form, two members | `9dafa550ff35b551abc3550177ac9586bd15f83015cca853dfc1c51ee8c3103d` |
| `ios_lacp_counters_group5.txt` | `domain-captures-2026-09-28/lag/captures/s1b-help__ios__012__s1b-extra-03-show-lacp-5-counters.txt` | ios-01 | `show lacp 5 counters` | 01:01:20.080881 to 01:01:20.351948 | IOS XE 17.06.05 | per-group form `show lacp 5 counters` | `4bb5ab6684a7dc71730442d7463d975476742cb2398fad73d161efbd6e6081fa` |
| `ios_lacp_counters_empty.txt` | `domain-captures-2026-09-28/lag/captures/pre__ios__013__s0-full-09-show-lacp-counters.txt` | ios-01 | `show lacp counters` | 00:54:11.004306 to 00:54:11.275360 | IOS XE 17.06.05 | no LACP group: empty output (0 bytes) | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| `ios_interfaces_po5_etherchannel.txt` | `domain-captures-2026-09-28/lag/captures/s2__ios__118__s2-t30-full-11-show-interfaces-port-channel5-etherchannel.txt` | ios-01 | `show interfaces Port-channel5 etherchannel` | 01:02:25.724130 to 01:02:26.025264 | IOS XE 17.06.05 | Gi3 active list, Gi4 passive list (suspended) | `6c9409439100c1d791e0ce8a3c632b78aaf7117bb0a432b4b705bc1f48a7c67d` |
| `ios_interfaces_po5_etherchannel_hot_standby.txt` | `domain-captures-2026-09-28/lag/captures/s5-4__ios__013__s5-4-after-full-11-show-interfaces-port-channel5-etherchannel.txt` | ios-01 | `show interfaces Port-channel5 etherchannel` | 01:34:10.081217 to 01:34:10.352220 | IOS XE 17.06.05 | `LACP Mode: Passive` bundled, `LACP Mode: Active` hot standby | `006d6c6e3a8296c69e08e07faf94815475ea5bac5038503a026d8783bf99148b` |
| `ios_interfaces_po5_etherchannel_none_active.txt` | `domain-captures-2026-09-28/lag/captures/s6__ios__013__s6-replaced-full-11-show-interfaces-port-channel5-etherchannel.txt` | ios-01 | `show interfaces Port-channel5 etherchannel` | 01:35:39.131440 to 01:35:39.402630 | IOS XE 17.06.05 | no member bundled, bucket list empty | `a98e01432e284bd6ba846af68b208c3cb5a7b85cbdb9ee62debfd3e08d7c3aa6` |
| `ios_interfaces_po5_etherchannel_absent.txt` | `domain-captures-2026-09-28/lag/captures/s7__ios__014__s7-rest-full-11-show-interfaces-port-channel5-etherchannel.txt` | ios-01 | `show interfaces Port-channel5 etherchannel` | 01:37:56.331359 to 01:37:56.602465 | IOS XE 17.06.05 | Port-channel5 removed: `% Invalid input` | `acff3f83cfda5e7e32765b28039dc0b126a47f3f71e1b0aa42fc8f5a96640424` |
| `ios_interfaces_gi3_etherchannel_empty.txt` | `domain-captures-2026-09-28/lag/captures/s2__ios__119__s2-t30-full-12-show-interfaces-gigabitethernet3-etherchannel.txt` | ios-01 | `show interfaces GigabitEthernet3 etherchannel` | 01:02:26.025909 to 01:02:26.296762 | IOS XE 17.06.05 | a member: empty output (0 bytes), no state age | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| `ios_interfaces_gi3.txt` | `domain-captures-2026-09-28/lag/captures/s2__ios__122__s2-t30-full-15-show-interfaces-gigabitethernet3.txt` | ios-01 | `show interfaces GigabitEthernet3` | 01:02:26.841355 to 01:02:27.142580 | IOS XE 17.06.05 | `2 interface resets` | `e0cd16a7e022f6ee7138ffa673f6e0614c088f28585460ea1156a8fc1d7602f9` |
| `ios_etherchannel_5_detail_refused.txt` | `domain-captures-2026-09-28/lag/captures/s1b__ios__159__s1b-t60-full-02-show-etherchannel-5-detail.txt` | ios-01 | `show etherchannel 5 detail` | 00:59:05.653575 to 00:59:05.924511 | IOS XE 17.06.05 | refused command | `2ac1d69ea9b92b84229f45027e30758576f4b3849675069a3680ecc0c473a8bd` |
| `ios_etherchannel_5_port_channel_refused.txt` | `domain-captures-2026-09-28/lag/captures/s1b__ios__160__s1b-t60-full-03-show-etherchannel-5-port-channel.txt` | ios-01 | `show etherchannel 5 port-channel` | 00:59:05.925114 to 00:59:06.197081 | IOS XE 17.06.05 | refused command | `2ac1d69ea9b92b84229f45027e30758576f4b3849675069a3680ecc0c473a8bd` |
| `ios_etherchannel_detail_refused.txt` | `domain-captures-2026-09-28/lag/captures/s1b__ios__161__s1b-t60-full-04-show-etherchannel-detail.txt` | ios-01 | `show etherchannel detail` | 00:59:06.197925 to 00:59:06.469014 | IOS XE 17.06.05 | refused command | `2ac1d69ea9b92b84229f45027e30758576f4b3849675069a3680ecc0c473a8bd` |
| `ios_etherchannel_help.txt` | `domain-captures-2026-09-28/lag/captures/s1b-help__ios__002__help-show-etherchannel.txt` | ios-01 | `show etherchannel ? (context help, raw stream, then Ctrl-U)` | 01:00:44.254982 to 01:00:47.056836 | IOS XE 17.06.05 | context help: only `load-balancing` and `summary` | `df1b82ba7ab06d34ff8991bfbc6eb5ee2aea294071564366913973c93bfbedd3` |
| `eos_port_channel_detailed_static.json` | `domain-captures-2026-09-28/lag/captures/s2b__eos__136__s2b-t120-full-02-show-port-channel-detailed-json.txt` | eos-01 | `show port-channel detailed \| json` | 01:06:21.965030 to 01:06:22.236412 | cEOS 4.32.0F-36401836.4320F (engineering build) | static member `lacpMode: "off"`, `protocol: "static"` | `9d318157e9eea9cabb221aa799431acfc665e43d63b1d29cdd213703d77f16f9` |
| `eos_port_channel_detailed_inactive.json` | `domain-captures-2026-09-28/lag/captures/s2__eos__109__s2-t30-full-02-show-port-channel-detailed-json.txt` | eos-01 | `show port-channel detailed \| json` | 01:02:23.186052 to 01:02:23.457227 | cEOS 4.32.0F-36401836.4320F (engineering build) | inactive member, no `lacpMode`, `partner not in sync` | `51a6dc21e41aa5d64158739f08b4bb2adde74949541965045d905338dd8c29bf` |
| `eos_port_channel_detailed_passive.json` | `domain-captures-2026-09-28/lag/captures/s2c__eos__109__s2c-t30-full-02-show-port-channel-detailed-json.txt` | eos-01 | `show port-channel detailed \| json` | 01:07:33.830836 to 01:07:34.101828 | cEOS 4.32.0F-36401836.4320F (engineering build) | `lacpMode: "passive"` | `d80227737e3635492840c2237b63530919084faf99094fb0537b7848a1e12730` |
| `eos_port_channel_detailed_never_inactive.json` | `domain-captures-2026-09-28/lag/captures/s6__eos__028__s6-restored-full-02-show-port-channel-detailed-json.txt` | eos-01 | `show port-channel detailed \| json` | 01:36:35.120915 to 01:36:35.392100 | cEOS 4.32.0F-36401836.4320F (engineering build) | `timeBecameInactive: 0.0` | `8fffa9fd159c7e25b5a8fc7a51f31a93198322ad27f9c69a9d799c1610b294a6` |
| `eos_port_channel_detailed_no_members.json` | `domain-captures-2026-09-28/lag/captures/s6__eos__004__s6-replaced-full-02-show-port-channel-detailed-json.txt` | eos-01 | `show port-channel detailed \| json` | 01:35:27.163808 to 01:35:27.434779 | cEOS 4.32.0F-36401836.4320F (engineering build) | after the EOS module run: Port-Channel6 with no member | `2277e8108ab0b5cd98134bf036a39d09bdeb528ab9129f52a411e669f14abaec` |
| `eos_port_channel_detailed_empty_reason.json` | `domain-captures-2026-09-28/lag/captures/s1b__eos__028__s1b-fast-r005-1-show-port-channel-detailed-json.txt` | eos-01 | `show port-channel detailed \| json` | 00:58:13.896638 to 00:58:14.167657 | cEOS 4.32.0F-36401836.4320F (engineering build) | `reasonUnconfigured: ""`, both `0.0` | `abc7168b5f3a87a20a403d936db5b6853c2a9a3d1fee1fdbb81bbf96998dede3` |
| `eos_port_channel_detailed_silent.json` | `domain-captures-2026-09-28/lag/captures/s4b__eos__237__s4b2-eos-r014-1-show-port-channel-detailed-json.txt` | eos-01 | `show port-channel detailed \| json` | 01:27:31.115088 to 01:27:31.386425 | cEOS 4.32.0F-36401836.4320F (engineering build) | partner silent about 86 s, Ethernet3 still active | `3cdf6d1a83d6460846e45e0e64e85eb5a3fae926392cb62a9686a3889c56a1a1` |
| `eos_port_channel_detailed_expired.json` | `domain-captures-2026-09-28/lag/captures/s4b__eos__244__s4b2-eos-r015-1-show-port-channel-detailed-json.txt` | eos-01 | `show port-channel detailed \| json` | 01:27:36.085491 to 01:27:36.356919 | cEOS 4.32.0F-36401836.4320F (engineering build) | Ethernet3 dropped from activePorts at expiry | `470cc142afa1fef8d36d6b4357d05cc962ef5232ca7a4b51987ab4395a60f702` |
| `eos_lacp_interface_detailed.json` | `domain-captures-2026-09-28/lag/captures/s2b__eos__138__s2b-t120-full-04-show-lacp-interface-detailed-json.txt` | eos-01 | `show lacp interface detailed \| json` | 01:06:22.539951 to 01:06:22.810938 | cEOS 4.32.0F-36401836.4320F (engineering build) | LACP member Ethernet2; static Ethernet3 absent | `27a057e01c27ce82fe8ebc7880f099782c8db49e7ac8813c15fcd03890d93253` |
| `eos_lacp_interface_detailed_silent.json` | `domain-captures-2026-09-28/lag/captures/s4b__eos__238__s4b2-eos-r014-2-show-lacp-interface-detailed-json.txt` | eos-01 | `show lacp interface detailed \| json` | 01:27:31.387307 to 01:27:31.658637 | cEOS 4.32.0F-36401836.4320F (engineering build) | Ethernet3 `actorLastRxTime` frozen, bits still in sync | `9ec2b7f6575ae648b41679a1be39c802d33bdcca2e63ec12060cdc6813237d5c` |
| `eos_lacp_interface_detailed_empty.json` | `domain-captures-2026-09-28/lag/captures/s1b__eos__029__s1b-fast-r005-2-show-lacp-interface-detailed-json.txt` | eos-01 | `show lacp interface detailed \| json` | 00:58:14.168578 to 00:58:14.499817 | cEOS 4.32.0F-36401836.4320F (engineering build) | no member in sync: `interfaces: {}` | `be0fa02860ae65deb3c4125240874912fd5e78c46c9dd5b4265878eb0b29d48a` |
| `eos_lacp_peer_detailed.json` | `domain-captures-2026-09-28/lag/captures/s4b__eos__003__s4b1-eos-r000-1-show-lacp-peer-detailed-json.txt` | eos-01 | `show lacp peer detailed \| json` | 01:23:10.145274 to 01:23:10.446634 | cEOS 4.32.0F-36401836.4320F (engineering build) | partner `8000,00-1e-49-ac-f4-00` | `900fffdbca0bc98fc93d8c5b67f9f16fa519dffb1c6ff99bd06ae441d4ecb281` |
| `eos_lacp_peer_detailed_priority.json` | `domain-captures-2026-09-28/lag/captures/s5-5__eos__009__s5-5-after-full-07-show-lacp-peer-detailed-json.txt` | eos-01 | `show lacp peer detailed \| json` | 01:35:06.910765 to 01:35:07.181855 | cEOS 4.32.0F-36401836.4320F (engineering build) | partner `0064,`, `partnerPortPriority: 100` | `9741e769e09afc9d09f393e6e88d56a09109acd494e7926cf85850881be07a9c` |
| `eos_lacp_peer_detailed_silent.json` | `domain-captures-2026-09-28/lag/captures/s4b__eos__241__s4b2-eos-r014-5-show-lacp-peer-detailed-json.txt` | eos-01 | `show lacp peer detailed \| json` | 01:27:32.202862 to 01:27:32.474574 | cEOS 4.32.0F-36401836.4320F (engineering build) | same round as the silent interface read | `544b74943752a6dc0477a850b2867f92020b00eaeb7b1e41243cddbfe3ba3c78` |
| `eos_lacp_peer_detailed_expired.json` | `domain-captures-2026-09-28/lag/captures/s4b__eos__248__s4b2-eos-r015-5-show-lacp-peer-detailed-json.txt` | eos-01 | `show lacp peer detailed \| json` | 01:27:37.173652 to 01:27:37.444726 | cEOS 4.32.0F-36401836.4320F (engineering build) | Ethernet3 dropped from the peer read at expiry | `900fffdbca0bc98fc93d8c5b67f9f16fa519dffb1c6ff99bd06ae441d4ecb281` |
| `eos_clock_silent.json` | `domain-captures-2026-09-28/lag/captures/s4b__eos__236__s4b2-eos-r014-0-show-clock-json.txt` | eos-01 | `show clock \| json` | 01:27:30.843570 to 01:27:31.114468 | cEOS 4.32.0F-36401836.4320F (engineering build) | `show clock | json` opening the silent round | `7e3f60d2a3f865bae7eae2a5fd3eda456d80f94f90ed9d36534d59f3ab6fa9e6` |
| `eos_lacp_sys_id_detailed.json` | `domain-captures-2026-09-28/lag/captures/s5-1__eos__011__s5-1-after-full-09-show-lacp-sys-id-detailed-json.txt` | eos-01 | `show lacp sys-id detailed \| json` | 01:31:51.623918 to 01:31:51.895110 | cEOS 4.32.0F-36401836.4320F (engineering build) | `lacp system-priority 200`: `00C8,` | `3a685259cbd41fdf01adedbda5047fd316072c6c93e81581f716a96a7c382af3` |
| `eos_lacp_sys_id_plain.json` | `domain-captures-2026-09-28/lag/captures/pre__eos__014__s0-full-08-show-lacp-sys-id-json.txt` | eos-01 | `show lacp sys-id \| json` | 00:54:19.992552 to 00:54:20.263807 | cEOS 4.32.0F-36401836.4320F (engineering build) | plain form, `8000,` | `2324a0add75fcb4b0b4d9ed55e7b668aff2565bde2055a8d79b4e7379b88a7bd` |
| `eos_lacp_counters.json` | `domain-captures-2026-09-28/lag/captures/s2b__eos__122__s2b-t30-full-10-show-lacp-counters-all-ports-json.txt` | eos-01 | `show lacp counters all-ports \| json` | 01:04:55.708768 to 01:04:56.040616 | cEOS 4.32.0F-36401836.4320F (engineering build) | one bundled member | `0b6c3b5b03d8f20425a034f4b35a9f862c478fe7de560912c7ded41cb6171c88` |
| `eos_lacp_counters_negotiation.json` | `domain-captures-2026-09-28/lag/captures/s2__eos__117__s2-t30-full-10-show-lacp-counters-all-ports-json.txt` | eos-01 | `show lacp counters all-ports \| json` | 01:02:25.512152 to 01:02:25.813351 | cEOS 4.32.0F-36401836.4320F (engineering build) | `actorPortStatus: "negotiation"` | `44d46ab48feb795ac37d93f1ac0b03fcf8d86249455fa2d50903b569406bdbf4` |
| `eos_lacp_counters_mismatch.json` | `domain-captures-2026-09-28/lag/captures/s2c2__eos__117__s2c2-t30-full-10-show-lacp-counters-all-ports-json.txt` | eos-01 | `show lacp counters all-ports \| json` | 01:20:12.800976 to 01:20:13.072042 | cEOS 4.32.0F-36401836.4320F (engineering build) | `actorPortStatus: "mismatchAgg"` | `6dfeaea758ad269f3f1743429c7763bf58f71a2ffe14280e3656a7305e889ed0` |
| `eos_lacp_counters_no_members.json` | `domain-captures-2026-09-28/lag/captures/s6__eos__012__s6-replaced-full-10-show-lacp-counters-all-ports-json.txt` | eos-01 | `show lacp counters all-ports \| json` | 01:35:29.368341 to 01:35:29.639385 | cEOS 4.32.0F-36401836.4320F (engineering build) | Port-Channel6 with `interfaces: {}` | `be0fa02860ae65deb3c4125240874912fd5e78c46c9dd5b4265878eb0b29d48a` |
| `eos_lacp_neighbor_refused.txt` | `domain-captures-2026-09-28/lag/captures/s0b__eos__006__s0b-04-show-lacp-neighbor.txt` | eos-01 | `show lacp neighbor` | 00:55:43.640923 to 00:55:43.912021 | cEOS 4.32.0F-36401836.4320F (engineering build) | refused command | `cde8160687e9f29ed1b03a25ba23d0628d47e04444b4311b8039d9ab3d00c72b` |
| `eos_lacp_neighbor_json_refused.txt` | `domain-captures-2026-09-28/lag/captures/pre__eos__012__s0-full-06-show-lacp-neighbor-json.txt` | eos-01 | `show lacp neighbor \| json` | 00:54:19.447959 to 00:54:19.719274 | cEOS 4.32.0F-36401836.4320F (engineering build) | refused command, `| json` form | `cde8160687e9f29ed1b03a25ba23d0628d47e04444b4311b8039d9ab3d00c72b` |
| `ios_etherchannel_summary_members_down.txt` | `domain-captures-2026-09-28/lag/captures/s1a2__ios__006__s1a2-full-01-show-etherchannel-summary.txt` | ios-01 | `show etherchannel summary` | 00:57:27.962663 to 00:57:28.233781 | IOS XE 17.06.05 | Gi3 and Gi4 `D` in LACP group 5, no partner yet | `c1bb592304e296f1b32025e2a94fc60451c5495277b7177803453a81e15033f8` |
| `ios_lacp_internal_plain_members_down.txt` | `domain-captures-2026-09-28/lag/captures/s1a2__ios__010__s1a2-full-05-show-lacp-internal.txt` | ios-01 | `show lacp internal` | 00:57:29.050443 to 00:57:29.321592 | IOS XE 17.06.05 | same round: both members listed, `down`, 0x4D | `67ccf2bc1ba5e6c8d80cba8b9bf00b99c1a6829b922cdd8ee1bc0ac1226aed8b` |
| `ios_lacp_neighbor_detail_no_partner.txt` | `domain-captures-2026-09-28/lag/captures/s1a2__ios__012__s1a2-full-07-show-lacp-neighbor-detail.txt` | ios-01 | `show lacp neighbor detail` | 00:57:29.624115 to 00:57:29.895107 | IOS XE 17.06.05 | same round: empty output (0 bytes), no partner heard | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| `eos_port_channel_detailed_rejoin.json` | `domain-captures-2026-09-28/lag/captures/s4b__eos__328__s4b2r-eos-r002-1-show-port-channel-detailed-json.txt` | eos-01 | `show port-channel detailed \| json` | 01:28:34.076685 to 01:28:34.347837 | cEOS 4.32.0F-36401836.4320F (engineering build) | Ethernet3 inactive while rejoining | `b69401bbcdb061ada7233e3a2f9b0fe7450a7bcb27b5d791dcadc167823dcf3a` |
| `eos_lacp_interface_detailed_rejoin.json` | `domain-captures-2026-09-28/lag/captures/s4b__eos__329__s4b2r-eos-r002-2-show-lacp-interface-detailed-json.txt` | eos-01 | `show lacp interface detailed \| json` | 01:28:34.348658 to 01:28:34.620003 | cEOS 4.32.0F-36401836.4320F (engineering build) | 0.27 s later: Ethernet3 `bundled` | `20366d1e0750a58a3ed7cfe0cefdffb4063dd8fa5c95e0cabb8d83caa40b2f81` |
| `eos_port_channel_10_detailed_veos.txt` | `veos-probe-2026-09-28/after-channel-group/show-port-channel-10-detailed.txt` | veos-probe | `show port-channel 10 detailed` | 00:29:59 to 00:30:30 (session bracket) | vEOS-lab 4.36.1F | text form, inactive Ethernet2 `Always`, `waiting for LACP response` | `afe13dd8c507b77be2f113dacbe6ce2eb85350df66af914b96048441549e7271` |
| `eos_port_channel_summary_refused_veos.txt` | `veos-probe-2026-09-28/after-channel-group/show-port-channel-summary.txt` | veos-probe | `show port-channel summary` | 00:29:59 to 00:30:30 (session bracket) | vEOS-lab 4.36.1F | refused command | `aff46915b0241600d6e56863cd79ae148f02c263d63b39ae49d8ed9c15e89f56` |

What these captures settle:

1. c8000v 17.06.05 has no `show etherchannel detail`, `show etherchannel 5 detail` or `show
   etherchannel 5 port-channel`; the context help lists only `load-balancing` and `summary`.
   cEOS 4.32.0F refuses every `show lacp neighbor` form. vEOS 4.36.1F refuses `show
   port-channel summary`. The refusal files are negative fixtures: every parser refuses them.
2. The `Port State Flags Decode` rows of `show lacp neighbor detail` print five values under
   four headings (`Active      Long       Long       Yes      Yes`); the actor rows print
   four. The parsers place both by shape and read the state byte.
3. At expiry c8000v clears the partner to `00000,0000.0000.0000`, port `0x0`, flags `SP`,
   state `0x0`, and keeps counting `Age` (98 s). cEOS keeps the partner bits in sync, freezes
   `actorLastRxTime` and drops the member from `activePorts` and from the peer read between
   86 s and 91 s (the silent round, then the expired round).
4. A static cEOS member prints `lacpMode: "off"` with `protocol: "static"`; it is absent from
   the LACP reads. An inactive member prints no `lacpMode`. cEOS prints `timeBecameInactive: 0.0` on
   inactive members (the `never_inactive` and `empty_reason` files), read as never; the vEOS
   text form prints `Always` in the same column. `reasonUnconfigured` can be `""`.
5. With both members down and no partner ever heard, c8000v lists the members in `show lacp
   internal` and prints nothing for `show lacp neighbor detail` (the `members_down` round). An
   empty partner read beside an LACP group is therefore not a disagreement; an empty actor
   read is.
6. Two cEOS reads taken 0.27 s apart while a member rejoined disagree: the port-channel read
   lists Ethernet3 inactive and the LACP read lists it `bundled` (the `rejoin` pair). The
   decode join refuses that round.
7. No vEOS 4.36.1F JSON capture of the LAG reads exists yet. It needs a vEOS capture with
   a peer.

## ACL published samples, 2026-09-27

The `*_acl_*_published_*` fixtures are published samples, not lab captures. They back
the uncertified ACL draft parsers only. None is a lab capture, none certifies a read,
and none may be an admission's negative fixture. A draft parser is certified only when
it is re-run byte for byte on an ios-01 or eos-01 capture with the envelope.

Genie files are byte-for-byte copies of the raw files in CiscoTestAutomation/genieparser
at commit `9a2df6a801c50bcf25e1ca49ffd82b2222da8695`, under
`https://github.com/CiscoTestAutomation/genieparser/blob/9a2df6a801c50bcf25e1ca49ffd82b2222da8695/src/genie/libs/parser/iosxe/tests/`.
They keep what the sample authors left in: command echo lines, `exec prompt timestamp`
lines, a trailing prompt, trailing spaces and a missing final newline. The tests remove
the named session lines in the test, never in the file.

| File | Source (path under the Genie tests directory, or URL) | Notes |
|---|---|---|
| `ios_acl_ipv4_published_genie_extended.txt` | `ShowIpAccessLists/cli/equal/golden_ip_access_list_output_output.txt` | one extended list, `eq www`; echo and two timestamp lines first |
| `ios_acl_ipv4_published_genie_standard.txt` | `ShowIpAccessLists/cli/equal/golden_output_customer_output.txt` | standard list 43: display form `, wildcard bits`, host without `host`, counters |
| `ios_acl_ipv4_published_genie_role_based.txt` | `ShowIpAccessLists/cli/equal/golden_ip_access_list_output_1_output.txt` | a role-based list, refused |
| `ios_acl_ipv4_published_genie_empty_list.txt` | `ShowAccessLists/cli/equal/golden_output_2_output.txt` | `show access-lists`; an empty extended list; trailing prompt |
| `ios_acl_ipv4_published_genie_fqdn_and_system.txt` | `ShowAccessLists/cli/equal/golden_output_3_output.txt` | an FQDN list and an extended list with the same name; system lists; `bootps` and `bootpc` |
| `ios_acl_mixed_published_genie_show_access_lists.txt` | `ShowAccessLists/cli/equal/golden_output_output.txt` | IPv4, IPv6 and MAC lists in one `show access-lists` output; option, dscp, precedence, ttl, multi-port `eq`, numeric ICMP type and code |
| `ios_acl_ipv6_published_genie_outfilter.txt` | `ShowIpv6AccessLists/cli/equal/golden_ipv6_access_list_output_output.txt` | ICMPv6 names, `deny 103`, `log-input`, `dscp default`, counters |
| `ios_acl_ipv6_published_genie_per_user.txt` | `ShowIpv6AccessLists/cli/equal/golden_ipv6_access_list_all_output_output.txt` | indented headers, a `(per-user)` list |
| `ios_acl_ipv6_published_genie_time_range.txt` | `ShowIpv6AccessLists/cli/equal/golden_output_3_output.txt` | `time-range GO (active)` |
| `ios_acl_ipv6_published_genie_fqdn.txt` | `ShowAccessLists/cli/equal/golden_output_4_output.txt` | an IPv6 FQDN list, refused |

Other sources:

| File | Source | Notes |
|---|---|---|
| `ios_acl_ipv4_published_cisco_resequenced.txt` | Cisco, IP Access List Entry Sequence Numbering, IOS XE 16.12, "Example: Resequencing Entries in an Access List", second output block: https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/sec_data_acl/configuration/xe-16-12/sec-data-acl-xe-16-12-book/sec-acl-seq-num.html | transcribed from the rendered page (the site refused a direct download), so whitespace is not guaranteed byte for byte. Shows sequence 10 displayed between 3 and 5, and a `Dynamic` entry |
| `ios_acl_attach_published_cisco_ios_unit.txt` | cisco.ios `v11.4.2` (`214d77e5`), `tests/unit/modules/network/ios/test_ios_acl_interfaces.py` lines 45 to 52, the `dedent` input of `test_ios_acl_interfaces_merged`, dedented by twelve spaces: https://github.com/ansible-collections/cisco.ios/blob/v11.4.2/tests/unit/modules/network/ios/test_ios_acl_interfaces.py | the output shape of the attachment read, as the module's own tests model it |
| `eos_acl_attach_published_arista_eos_unit.txt` | arista.eos `v12.2.0` (`b0137236`), `tests/unit/modules/network/eos/fixtures/eos_acl_interfaces_config.cfg`, byte for byte: https://github.com/ansible-collections/arista.eos/blob/v12.2.0/tests/unit/modules/network/eos/fixtures/eos_acl_interfaces_config.cfg | column-zero attachment lines (EOS indents three spaces) and a `monitor session ... ip access-group` line the read's filter also matches |
| `eos_acl_config_published_arista_eos_unit.txt` | same tag, `tests/unit/modules/network/eos/fixtures/eos_acls_config.cfg`, byte for byte | EOS rule text for the grammar |
| `eos_acl_config_published_arista_eos_unit_idempotent.txt` | same tag, `tests/unit/modules/network/eos/fixtures/eos_acls_idempotent.cfg`, byte for byte | numbered remarks, `eq https` |
| `eos_acl_ipv4_published_anta_success.json` | aristanetworks/anta at `38cf3432de2394d1573b28a9afd187c4a85447ce`, `tests/units/anta_tests/test_security.py` lines 649 to 666, `eos_data[0]` of `(VerifyIPv4ACL, "success")`: https://github.com/aristanetworks/anta/blob/38cf3432de2394d1573b28a9afd187c4a85447ce/tests/units/anta_tests/test_security.py | the Python literal written as JSON with `json.dumps(indent=2)`; values and key order unchanged. ANTA's test data carries only `name`, `sequence`, `sequenceNumber` and `text` |
| `eos_acl_ipv4_published_anta_unsorted.json` | same file, lines 810 to 823, `(VerifyIPv4ACL, "failure-all-type")` | sequence 40 listed before 30 |
| `eos_acl_ipv4_published_anta_empty.json` | same file, line 686, `(VerifyIPv4ACL, "failure-no-acl-list")` | `{"aclList": []}` |

What these samples could not settle is now answered by the 2026-09-28 lab captures in the
last section of this file (port, ICMP and protocol names on both vendors, the EOS JSON keys,
IPv6 JSON, list types, empty and numbered lists, the attachment reads). Still open: the IOS
FQDN list rendering (c8000v 17.06 refuses an FQDN entry without an object group), the IOS
`(N matches)` counter, the IOS `log` cookie and lock-and-key forms (17.06 refuses both), and a
role-based list (the lab has no TrustSec). The published samples stay the only fixtures for
those forms.

## ACL and interface-block lab captures, 2026-09-27

Real device output from the day 0 lab window (lab run log, 2026-09-27). Same devices
and session method as the first section: eos-01 is cEOS `4.32.0F-36401836.4320F`, ios-01
is c8000v IOS-XE 17.06.05. Files are byte for byte; LF line ends.

| File | Device | Command | Capture | Notes |
|---|---|---|---|---|
| `eos_acl_ipv4_pe9.json` | eos-01 | `show ip access-lists \| json` | P-E9, 23:32 UTC, `probe/pe9-acl.json` (equal to the output in `probe/pe9-eos-apply.txt`) | three lists: the dynamic `$$arbgp-ttlSec-ip-vrf-default$$`, the standard `CV_PROBE` the probe configured (`10 permit host 10.100.255.9`), and the read-only `default-control-plane-acl` with 27 rules. Certifies the list keys (`type`, `standard`, `readonly`, `dynamic`), the rule keys (`action`, `log`, `ruleFilter`) and every EOS port and protocol name the control-plane list prints |
| `eos_acl_ipv4_summary_pe9.json` | eos-01 | `show ip access-lists summary \| json` | P-E9, same session, `probe/pe9-acl-summary.json` | configured and active ingress and egress binding points per list, each `{name, vrf}`: `bgp` and `control-plane`. cEOS refused `ip access-group` on a loopback (`% Invalid input`), so no interface entry is certified yet |
| `ios_interfaces_running_config_excerpt.txt` | ios-01 | `show running-config` | the read-only LAG baseline, 23:33 UTC, `probe/lag-ios-before.txt` lines 186 to 235 | the interface blocks only, cut at their first and last line; nothing inside changed. It is not the `\| section ^interface` output: that read's framing is P-I9 |
| `eos_interfaces_running_config_excerpt.txt` | eos-01 | `show running-config` | P-E9, `probe/pe9-eos-after.txt` lines 27 to 56 | the interface blocks only, including empty blocks (`interface Ethernet2` then `!`). The `section ^interface` framing waits for its eos-01 capture |

## ACL lab captures, 2026-09-28 (vEOS-lab 4.36.1F and ios-01)

Real device output. Sources are relative to the raw capture tree kept with the lab records;
`acl-eos-captures-2026-09-28/index.md` and `domain-captures-2026-09-28/acl-ios/index.md` map
every step to its configuration, session stream and restore check. Every file is a
byte-for-byte copy (checked with `cmp`); LF line ends.

Method, both devices: a Paramiko interactive shell, `terminal length 0` (`enable` first on
EOS), the command echo and the trailing prompt removed, CRLF to LF, nothing else edited. It is
the method of the first section. The UTC bracket is the controller clock at the send and at
the returned prompt, from each step's `timing.tsv` (EOS) or `index.tsv` (IOS).

### vEOS-lab 4.36.1F (`4.36.1F-48405728.4361F`), 2026-09-28

The probe `converg-veos-probe` on the lab host, SSH 127.0.0.1:46019, lab window 00:37 to 01:46 UTC.
Every change was removed; `show running-config` after each removal is byte-identical to the
named prior state (`index.md`).

| File | Source | Command | UTC |
|---|---|---|---|
| `eos_acl_ipv4_veos_pe1.json` | `acl-eos-captures-2026-09-28/captures/P-E1/ip-acl.json` | `show ip access-lists \| json` | 00:42:17 to 00:42:28 |
| `eos_acl_ipv4_veos_pe2.json` | `acl-eos-captures-2026-09-28/captures/P-E2/ip-acl.json` | `show ip access-lists \| json` | 00:40:29 to 00:40:39 |
| `eos_acl_ipv4_veos_pe3.json` | `acl-eos-captures-2026-09-28/captures/P-E3/ip-acl.json` | `show ip access-lists \| json` | 00:43:30 to 00:43:40 |
| `eos_acl_ipv4_summary_veos_pe3_after_removal.json` | `acl-eos-captures-2026-09-28/captures/P-E3/after-removal/ip-acl-summary.json` | `show ip access-lists summary \| json` | 00:44:55 to 00:45:06 |
| `eos_acl_ipv4_veos_pe4.json` | `acl-eos-captures-2026-09-28/captures/P-E4/ip-acl.json` | `show ip access-lists \| json` | 00:45:24 to 00:45:34 |
| `eos_acl_ipv4_veos_pe5.json` | `acl-eos-captures-2026-09-28/captures/P-E5/ip-acl.json` | `show ip access-lists \| json` | 00:52:14 to 00:52:24 |
| `eos_acl_ipv4_summary_veos_pe5_after_removal.json` | `acl-eos-captures-2026-09-28/captures/P-E5/after-removal/ip-acl-summary.json` | `show ip access-lists summary \| json` | 00:53:27 to 00:53:37 |
| `eos_acl_ipv4_veos_pe5b.json` | `acl-eos-captures-2026-09-28/captures/P-E5b/ip-acl-v4.json` | `show ip access-lists CONVERG_ACL_V4 \| json` | 01:38:34 to 01:38:35 |
| `eos_acl_ipv4_veos_pe6.json` | `acl-eos-captures-2026-09-28/captures/P-E6/ip-acl.json` | `show ip access-lists \| json` | 00:53:57 to 00:54:07 |
| `eos_acl_ipv4_veos_pe6r_cv_e6.json` | `acl-eos-captures-2026-09-28/captures/P-E6r/cv-e6.json` | `show ip access-lists CV_E6 \| json` | 01:24:44 to 01:24:44 |
| `eos_acl_ipv6_veos_pe6r_cv_e8.json` | `acl-eos-captures-2026-09-28/captures/P-E6r/cv-e8.json` | `show ipv6 access-lists CV_E8 \| json` | 01:24:44 to 01:24:45 |
| `eos_acl_ipv4_veos_pe6n_num_tcp.json` | `acl-eos-captures-2026-09-28/captures/P-E6n/num-tcp.json` | `show ip access-lists CV_NUM_TCP \| json` | 01:42:00 to 01:42:00 |
| `eos_acl_ipv4_veos_pe6n_num_udp.json` | `acl-eos-captures-2026-09-28/captures/P-E6n/num-udp.json` | `show ip access-lists CV_NUM_UDP \| json` | 01:42:00 to 01:42:01 |
| `eos_acl_ipv4_veos_pe6n_num_icmp.json` | `acl-eos-captures-2026-09-28/captures/P-E6n/num-icmp.json` | `show ip access-lists CV_NUM_ICMP \| json` | 01:42:01 to 01:42:01 |
| `eos_acl_ipv4_veos_pe6n_num_proto.json` | `acl-eos-captures-2026-09-28/captures/P-E6n/num-proto.json` | `show ip access-lists CV_NUM_PROTO \| json` | 01:42:01 to 01:42:01 |
| `eos_acl_ipv6_veos_pe6n_num_icmp6.json` | `acl-eos-captures-2026-09-28/captures/P-E6n/num-icmp6.json` | `show ipv6 access-lists CV_NUM_ICMP6 \| json` | 01:42:01 to 01:42:02 |
| `eos_acl_ipv6_veos_pe6n_num_proto6.json` | `acl-eos-captures-2026-09-28/captures/P-E6n/num-proto6.json` | `show ipv6 access-lists CV_NUM_PROTO6 \| json` | 01:42:02 to 01:42:02 |
| `eos_acl_help_veos_pe6t_tcp_eq.txt` | `acl-eos-captures-2026-09-28/captures/P-E6t/help-tcp-eq.txt` | `permit tcp any any eq ?` | 01:25:24 to 01:25:25 |
| `eos_acl_help_veos_pe6t_udp_eq.txt` | `acl-eos-captures-2026-09-28/captures/P-E6t/help-udp-eq.txt` | `permit udp any any eq ?` | 01:25:27 to 01:25:28 |
| `eos_acl_help_veos_pe6t_icmp.txt` | `acl-eos-captures-2026-09-28/captures/P-E6t/help-icmp.txt` | `permit icmp any any ?` | 01:25:29 to 01:25:31 |
| `eos_acl_help_veos_pe6t_icmpv6.txt` | `acl-eos-captures-2026-09-28/captures/P-E6t/help-icmpv6.txt` | `permit icmpv6 any any ?` | 01:25:38 to 01:25:40 |
| `eos_acl_ipv4_veos_pe7.json` | `acl-eos-captures-2026-09-28/captures/P-E7/ip-acl.json` | `show ip access-lists \| json` | 00:55:40 to 00:55:50 |
| `eos_acl_ipv6_veos_pe8.json` | `acl-eos-captures-2026-09-28/captures/P-E8/ipv6-acl.json` | `show ipv6 access-lists \| json` | 01:01:42 to 01:01:53 |
| `eos_acl_ipv6_veos_base.json` | `acl-eos-captures-2026-09-28/captures/BASE/ipv6-acl.json` | `show ipv6 access-lists \| json` | 00:39:07 to 00:39:17 |
| `eos_interfaces_section_veos_base.txt` | `acl-eos-captures-2026-09-28/captures/BASE/rc-section-interface-anchored.txt` | `show running-config section ^interface` | 00:39:50 to 00:39:50 |
| `eos_acl_ipv4_summary_veos_pe9.json` | `acl-eos-captures-2026-09-28/captures/P-E9/ip-acl-summary.json` | `show ip access-lists summary \| json` | 01:11:51 to 01:12:01 |
| `eos_acl_ipv6_summary_veos_pe9.json` | `acl-eos-captures-2026-09-28/captures/P-E9/ipv6-acl-summary.json` | `show ipv6 access-lists summary \| json` | 01:12:01 to 01:12:11 |
| `eos_acl_ipv4_veos_pe9.json` | `acl-eos-captures-2026-09-28/captures/P-E9/ip-acl.json` | `show ip access-lists \| json` | 01:11:09 to 01:11:20 |
| `eos_interfaces_section_veos_pe9.txt` | `acl-eos-captures-2026-09-28/captures/P-E9/rc-section-interface-anchored.txt` | `show running-config section ^interface` | 01:12:13 to 01:12:14 |
| `eos_acl_ipv4_summary_veos_pe9u.json` | `acl-eos-captures-2026-09-28/captures/P-E9u/ip-acl-summary.json` | `show ip access-lists summary \| json` | 01:20:25 to 01:20:35 |
| `eos_acl_ipv6_summary_veos_pe9u.json` | `acl-eos-captures-2026-09-28/captures/P-E9u/ipv6-acl-summary.json` | `show ipv6 access-lists summary \| json` | 01:20:35 to 01:20:45 |
| `eos_acl_ipv4_veos_pe9u.json` | `acl-eos-captures-2026-09-28/captures/P-E9u/ip-acl.json` | `show ip access-lists \| json` | 01:19:43 to 01:19:54 |
| `eos_acl_ipv6_veos_pe9u.json` | `acl-eos-captures-2026-09-28/captures/P-E9u/ipv6-acl.json` | `show ipv6 access-lists \| json` | 01:20:04 to 01:20:14 |
| `eos_interfaces_section_veos_pe9u.txt` | `acl-eos-captures-2026-09-28/captures/P-E9u/rc-section-interface-anchored.txt` | `show running-config section ^interface` | 01:20:47 to 01:20:47 |
| `eos_acl_ipv4_summary_veos_pe9s.json` | `acl-eos-captures-2026-09-28/captures/P-E9s/ip-acl-summary.json` | `show ip access-lists summary \| json` | 01:22:07 to 01:22:17 |
| `eos_acl_ipv4_veos_ne1.json` | `acl-eos-captures-2026-09-28/captures/N-E1/ip-acl.json` | `show ip access-lists \| json` | 01:04:18 to 01:04:28 |
| `eos_acl_ipv4_veos_ne2.json` | `acl-eos-captures-2026-09-28/captures/N-E2/ip-acl.json` | `show ip access-lists \| json` | 00:59:03 to 00:59:13 |
| `eos_acl_ipv4_summary_veos_ne2_after_removal.json` | `acl-eos-captures-2026-09-28/captures/N-E2/after-removal/ip-acl-summary.json` | `show ip access-lists summary \| json` | 01:00:15 to 01:00:26 |
| `eos_acl_ipv4_veos_ne7.json` | `acl-eos-captures-2026-09-28/captures/N-E7/ip-acl.json` | `show ip access-lists \| json` | 01:05:59 to 01:06:10 |
| `eos_acl_ipv4_veos_m2_before.json` | `acl-eos-captures-2026-09-28/captures/M2/before/ip-acl.json` | `show ip access-lists \| json` | 01:34:05 to 01:34:16 |
| `eos_acl_ipv4_veos_m2_after.json` | `acl-eos-captures-2026-09-28/captures/M2/after/ip-acl.json` | `show ip access-lists \| json` | 01:35:33 to 01:35:43 |
| `eos_acl_ipv4_veos_m3_after.json` | `acl-eos-captures-2026-09-28/captures/M3/after/ip-acl.json` | `show ip access-lists \| json` | 01:29:07 to 01:29:17 |
| `eos_acl_ipv4_veos_m4_after.json` | `acl-eos-captures-2026-09-28/captures/M4/after/ip-acl.json` | `show ip access-lists \| json` | 01:27:41 to 01:27:51 |
| `eos_acl_ipv4_summary_veos_ma_before.json` | `acl-eos-captures-2026-09-28/captures/MA/before/ip-acl-summary.json` | `show ip access-lists summary \| json` | 01:31:36 to 01:31:46 |
| `eos_acl_ipv6_summary_veos_ma_before.json` | `acl-eos-captures-2026-09-28/captures/MA/before/ipv6-acl-summary.json` | `show ipv6 access-lists summary \| json` | 01:31:46 to 01:31:57 |
| `eos_interfaces_section_veos_ma_before.txt` | `acl-eos-captures-2026-09-28/captures/MA/before/rc-section-interface-anchored.txt` | `show running-config section ^interface` | 01:31:58 to 01:31:58 |
| `eos_interfaces_section_veos_ma_after.txt` | `acl-eos-captures-2026-09-28/captures/MA/after/rc-section-interface-anchored.txt` | `show running-config section ^interface` | 01:33:23 to 01:33:23 |
| `eos_interfaces_section_veos_vxlan.txt` | `acl-eos-captures-2026-09-28/vxlan/applied/rc-section-interface-anchored.txt` | `show running-config section ^interface` | 01:43:25 to 01:43:25 |

Module results: the registered Ansible result (ansible-core 2.20.8, arista.eos 12.2.0,
netcommon 8.7.1). They are fixtures for the module-defect tests, never for a parser. The UTC
bracket lies between the reads before and after the run.

| File | Source | Task | UTC |
|---|---|---|---|
| `eos_acl_result_veos_m2_run1.json`, `eos_acl_result_veos_m2_run2.json` | `acl-eos-captures-2026-09-28/captures/M2/M2-run1.json`, `M2-run2.json` | `eos_acls` `replaced`, CONVERG_ACL_ORD reversed, no sequences (`tools/ansible/M2.yml`) | 01:35:09 to 01:35:32 |
| `eos_acl_result_veos_m3_run1.json`, `eos_acl_result_veos_m3_run2.json` | `captures/M3/M3-run1.json`, `M3-run2.json` | `eos_acls` `merged`, `{sequence: 20, log: true}` (`M3.yml`) | 01:28:45 to 01:29:06 |
| `eos_acl_result_veos_m4_deleted.json` | `captures/M4/M4-deleted-with-entry.json` | `eos_acls` `deleted` with entry 20 listed (`M4.yml`) | 01:27:16 to 01:27:40 |
| `eos_acl_result_veos_ma1_gathered.json`, `eos_acl_result_veos_ma2_merged.json` | `captures/MA/MA1-eos_acl_interfaces-gathered.json`, `MA2-eos_acl_interfaces-merged.json` | `eos_acl_interfaces` `gathered`, then `merged` ipv6 CONVERG_ACL_SAME out on Ethernet1 (`MA.yml`) | 01:31:59 to 01:32:19 |

Derived tables, not device output: computed from the P-E6n JSON and the P-E6t help streams
above. `test_eos_acl_tables.py` regenerates each one from those fixtures and requires a
byte-for-byte match, and `bindings/eos_acl_tables.py` must equal them.

| File | Source |
|---|---|
| `eos_acl_names_tcp.tsv` | `acl-eos-captures-2026-09-28/derived/eos-port-names-tcp.tsv` |
| `eos_acl_names_udp.tsv` | `acl-eos-captures-2026-09-28/derived/eos-port-names-udp.tsv` |
| `eos_acl_names_icmp.tsv` | `acl-eos-captures-2026-09-28/derived/eos-icmp-names.tsv` |
| `eos_acl_names_icmpv6.tsv` | `acl-eos-captures-2026-09-28/derived/eos-icmpv6-names.tsv` |
| `eos_acl_names_protocols.tsv` | `acl-eos-captures-2026-09-28/derived/eos-protocol-numbers.tsv` |

The after-removal fixtures are the summary read, because those steps read only the summary
and the configuration after the removal; `sequenceLength` shows the restored size. The TCP and
UDP tables hold 166 and 129 names, as many as the help streams list (an earlier count said
165 and 128).

### ios-01 (c8000v, `Cisco IOS XE Software, Version 17.06.05`), 2026-09-28

Lab window 02:04 to 02:21 UTC. Configuration transcripts and every device reply are in
`domain-captures-2026-09-28/acl-ios/config-log.md`; the configuration was removed at the end
(`rest-diff-ios.txt`).

| File | Source | Command | UTC |
|---|---|---|---|
| `ios_acl_ipv4_pi6.txt` | `domain-captures-2026-09-28/acl-ios/captures/PI6__ios__003__PI6-01-show-ip-access-lists.txt` | `show ip access-lists` | 02:05:29 to 02:05:30 |
| `ios_time_range_pi6.txt` | `domain-captures-2026-09-28/acl-ios/captures/PI6__ios__014__PI6-12-show-time-range.txt` | `show time-range` | 02:05:33 to 02:05:33 |
| `ios_acl_ipv4_pi8b.txt` | `domain-captures-2026-09-28/acl-ios/captures/PI8b__ios__003__PI8b-01-show-ip-access-lists.txt` | `show ip access-lists` | 02:08:05 to 02:08:05 |
| `ios_acl_ipv6_pi8b.txt` | `domain-captures-2026-09-28/acl-ios/captures/PI8b__ios__004__PI8b-02-show-ipv6-access-list.txt` | `show ipv6 access-list` | 02:08:05 to 02:08:06 |
| `ios_acl_config_pi8b.txt` | `domain-captures-2026-09-28/acl-ios/captures/PI8b__ios__007__PI8b-05-show-running-config-section-access-list.txt` | `show running-config \| section access-list` | 02:08:06 to 02:08:07 |
| `ios_interfaces_section_pi9.txt` | `domain-captures-2026-09-28/acl-ios/captures/PI9__ios__012__PI9-10-show-running-config-section-interface.txt` | `show running-config \| section ^interface` | 02:08:18 to 02:08:19 |
| `ios_interfaces_include_pi9.txt` | `domain-captures-2026-09-28/acl-ios/captures/PI9__ios__008__PI9-06-show-running-config-include-interface-ip-access-group-ipv6-t.txt` | `show running-config \| include ^interface\|ip access-group\|ipv6 traffic-filter` | 02:08:17 to 02:08:17 |
| `ios_acl_ipv4_pi9.txt` | `domain-captures-2026-09-28/acl-ios/captures/PI9__ios__003__PI9-01-show-ip-access-lists.txt` | `show ip access-lists` | 02:08:15 to 02:08:16 |
| `ios_acl_ipv4_pi10r.txt` | `domain-captures-2026-09-28/acl-ios/captures/PI10r__ios__003__PI10r-01-show-ip-access-lists.txt` | `show ip access-lists` | 02:08:35 to 02:08:36 |
| `ios_acl_ipv6_pi10r.txt` | `domain-captures-2026-09-28/acl-ios/captures/PI10r__ios__004__PI10r-02-show-ipv6-access-list.txt` | `show ipv6 access-list` | 02:08:36 to 02:08:36 |
| `ios_acl_all_pi10r.txt` | `domain-captures-2026-09-28/acl-ios/captures/PI10r__ios__005__PI10r-03-show-access-lists.txt` | `show access-lists` | 02:08:36 to 02:08:36 |
| `ios_acl_config_pi10r.txt` | `domain-captures-2026-09-28/acl-ios/captures/PI10r__ios__007__PI10r-05-show-running-config-section-access-list.txt` | `show running-config \| section access-list` | 02:08:36 to 02:08:37 |
| `ios_acl_ipv4_ni1.txt` | `domain-captures-2026-09-28/acl-ios/captures/NI1__ios__003__NI1-01-show-ip-access-lists.txt` | `show ip access-lists` | 02:08:44 to 02:08:45 |
| `ios_acl_ipv4_ni2.txt` | `domain-captures-2026-09-28/acl-ios/captures/NI2__ios__003__NI2-01-show-ip-access-lists.txt` | `show ip access-lists` | 02:08:54 to 02:08:55 |
| `ios_acl_ipv4_ni2_restored.txt` | `domain-captures-2026-09-28/acl-ios/captures/NI2__ios__013__NI2-restored-00-show-ip-access-lists.txt` | `show ip access-lists` | 02:08:58 to 02:08:59 |
| `ios_interfaces_section_ni6.txt` | `domain-captures-2026-09-28/acl-ios/captures/NI6__ios__012__NI6-10-show-running-config-section-interface.txt` | `show running-config \| section ^interface` | 02:09:39 to 02:09:40 |
| `ios_acl_ipv4_ni7.txt` | `domain-captures-2026-09-28/acl-ios/captures/NI7__ios__003__NI7-01-show-ip-access-lists.txt` | `show ip access-lists` | 02:09:47 to 02:09:47 |
| `ios_acl_ipv4_m1a.txt` | `domain-captures-2026-09-28/acl-ios/captures/M1a__ios__003__M1a-ios_acls-merged-unsequenced-run1-01-show-ip-access-lists.txt` | `show ip access-lists` | 02:10:10 to 02:10:10 |
| `ios_acl_ipv4_m1b.txt` | `domain-captures-2026-09-28/acl-ios/captures/M1b__ios__003__M1b-ios_acls-merged-unsequenced-run2-01-show-ip-access-lists.txt` | `show ip access-lists` | 02:10:31 to 02:10:32 |
| `ios_acl_ipv4_m5.txt` | `domain-captures-2026-09-28/acl-ios/captures/M5__ios__003__M5-ios_acls-replaced-V4-no-sequences-01-show-ip-access-lists.txt` | `show ip access-lists` | 02:19:50 to 02:19:51 |
| `ios_acl_config_ni1.txt` | `domain-captures-2026-09-28/acl-ios/captures/NI1__ios__007__NI1-05-show-running-config-section-access-list.txt` | `show running-config \| section access-list` | 02:08:45 to 02:08:46 |
| `ios_acl_config_ni2.txt` | `domain-captures-2026-09-28/acl-ios/captures/NI2__ios__007__NI2-05-show-running-config-section-access-list.txt` | `show running-config \| section access-list` | 02:08:55 to 02:08:56 |
| `ios_acl_config_m1a.txt` | `domain-captures-2026-09-28/acl-ios/captures/M1a__ios__007__M1a-ios_acls-merged-unsequenced-run1-05-show-running-config-section-access-list.txt` | `show running-config \| section access-list` | 02:10:11 to 02:10:12 |
| `ios_acl_config_m1b.txt` | `domain-captures-2026-09-28/acl-ios/captures/M1b__ios__007__M1b-ios_acls-merged-unsequenced-run2-05-show-running-config-section-access-list.txt` | `show running-config \| section access-list` | 02:10:33 to 02:10:33 |
| `ios_acl_config_m5.txt` | `domain-captures-2026-09-28/acl-ios/captures/M5__ios__007__M5-ios_acls-replaced-V4-no-sequences-05-show-running-config-section-access-list.txt` | `show running-config \| section access-list` | 02:19:52 to 02:19:52 |
| `ios_interfaces_section_m6a.txt` | `domain-captures-2026-09-28/acl-ios/captures/M6a__ios__012__M6a-ios_acl_interfaces-merged-lo101-10-show-running-config-section-interface.txt` | `show running-config \| section ^interface` | 02:20:10 to 02:20:11 |
| `ios_interfaces_section_m6b.txt` | `domain-captures-2026-09-28/acl-ios/captures/M6b__ios__012__M6b-ios_acl_interfaces-replaced-lo101-10-show-running-config-section-interface.txt` | `show running-config \| section ^interface` | 02:20:28 to 02:20:29 |

Module results: the registered Ansible result (cisco.ios over network_cli). Fixtures for the
module tests only. The UTC bracket lies between the end of the previous step's reads and the
start of this step's reads.

| File | Source | Task | UTC |
|---|---|---|---|
| `ios_acl_result_m1a.json`, `ios_acl_result_m1b.json` | `domain-captures-2026-09-28/acl-ios/ansible/M1a__ios_acls-merged-unsequenced-run1.result.json`, `M1b__ios_acls-merged-unsequenced-run2.result.json` | `ios_acls` `merged`, CONVERG_ACL_M1 with two unsequenced entries, run twice | 02:09:52 to 02:10:10; 02:10:14 to 02:10:31 |
| `ios_acl_result_m5.json` | `acl-ios/ansible/M5__ios_acls-replaced-V4-no-sequences.result.json` | `ios_acls` `replaced`, CONVERG_ACL_V4 with three entries, no sequences | 02:10:35 to 02:19:50 |
| `ios_acl_result_m6a.json` | `acl-ios/ansible/M6a__ios_acl_interfaces-merged-lo101.result.json` | `ios_acl_interfaces` `merged`, CONVERG_ACL_ORD in on Loopback101 | 02:19:54 to 02:20:07 |
| `ios_acl_result_m6b.json` | `acl-ios/ansible/M6b__ios_acl_interfaces-replaced-lo101.result.json` | `ios_acl_interfaces` `replaced`, CONVERG_ACL_V4 out on Loopback101 | 02:20:11 to 02:20:25 |

Facts these captures show that the parser design did not state:

1. On 17.06, `sequence 20 remark v6 fixture` followed by a rule at `sequence 20` leaves no
   remark: neither `show ipv6 access-list` nor the configuration prints it
   (`ios_acl_config_pi8b.txt` and the P-I7 transcript). An IPv6 remark holds its own sequence,
   so the IPv4 join rule (a remark joins the entry with its sequence) is uncertified for IPv6.
2. `ruleFilter.standard` is true for a standard list's rule on cEOS 4.32 (P-E9) and false on
   vEOS 4.36 (P-E2). The parser reads the list's own `standard` flag only.
3. vEOS prints `implicitRule` as one rule (`deny ip any any`, `deny ipv6 any any`, `deny any`);
   cEOS 4.32 prints an empty array.
4. The vEOS IPv6 default control-plane list prints `permit rsvp any any` with protocol 46.
   P-E6n did not enter 46 for IPv6, so that row certifies `rsvp` on IPv6.
5. `mobile_redirect` in the eos_acls argspec is not a word vEOS accepts; the device name for
   type 32 is `mobile-host-redirect`.

## IOS ACL name tables, ios-01 (c8000v, `Cisco IOS XE Software, Version 17.06.05`)

Two captures on ios-01, same session method as the ACL captures above (`terminal length
0`, the command echo and the trailing prompt removed, CRLF to LF, nothing else edited).
Sources are relative to the raw capture tree kept with the lab records; each directory's
`index.md` and `index.tsv` map every file to its command and UTC bracket. Every file is a
byte-for-byte copy; the configuration transcripts are `config-log.md` renamed to `.txt`.
The lists the captures created were removed, and the running configuration before and
after differs only in the `! Last configuration change` line.

### Port-name capture, 2026-09-29

| File | Source | Command | UTC |
|---|---|---|---|
| `ios_acl_help_tcp_eq_raw.txt` | `ios-port-capture-2026-09-29/captures/P1__ios__004__help-permit-tcp-any-any-eq.txt` | `permit tcp any any eq ?` inside `ip access-list extended CV_PORTS`, raw stream: the echo and the reprinted prompt kept | 17:04:17.324 to 17:04:17.975 |
| `ios_acl_help_tcp_eq.txt` | `.../P1__ios__004__help-permit-tcp-any-any-eq.stripped.txt` | the same help, echo and prompt lines removed | same |
| `ios_acl_help_udp_eq_raw.txt`, `ios_acl_help_udp_eq.txt` | `.../P1__ios__005__help-permit-udp-any-any-eq.txt`, `.stripped.txt` | `permit udp any any eq ?` | 17:04:18.747 to 17:04:19.399 |
| `ios_acl_help_icmp_raw.txt`, `ios_acl_help_icmp.txt` | `.../P1__ios__006__help-permit-icmp-any-any.txt`, `.stripped.txt` | `permit icmp any any ?` | 17:04:20.172 to 17:04:20.822 |
| `ios_acl_ipv4_ports_onep.txt` | `.../P1__ios__008__show-ip-access-lists-cv-ports.txt` | `show ip access-lists CV_PORTS` | 17:04:24.581 to 17:04:24.852 |
| `ios_acl_config_ports_onep.txt` | `.../P1__ios__009__section-cv-ports.txt` | `show running-config \| section CV_PORTS` | 17:04:24.853 to 17:04:25.244 |
| `ios_acl_ports_config_log.txt` | `ios-port-capture-2026-09-29/config-log.md` | the configuration transcript: CV_PORTS entries 10 to 60, then its removal | 17:04:22.139 to 17:04:26.058 |

What it shows. The TCP help lists 36 names and the UDP help 28, each with its number
(`bgp  Border Gateway Protocol (179)`). `onep-plain` is 15001 and `onep-tls` is 15002
(`Onep Cleartext (15001)`, `Onep TLS (15002)`): entered as names they print as names, and
`eq 15001` and `eq 15002` are refused with `% Duplicate entry exists at sequence 10` and
`20`. `eq 5001` and `eq 5002` print as numbers, so they have no name on this release.
cisco.ios 11.4.2 maps the two names to 5001 and 5002, 11.6.0 to 15001 and 15002; the
tables follow the device. The ICMP help lists 44 message names and gives no numbers.

Open: TCP 514 has two names, `cmd` (`Remote commands (rcmd, 514)`) and `syslog`; which
one `eq 514` prints is not captured, so neither is certified. The ICMP numbers come from
RFC 792 and RFC 1812 and stay uncertified until a capture enters each type and code by
number and reads back the name.

### IGMP capture, 2026-09-28

| File | Source | Command | UTC |
|---|---|---|---|
| `ios_acl_help_igmp_raw.txt`, `ios_acl_help_igmp.txt` | `igmp-capture-2026-09-28/captures/P1__ios__004__help-permit-igmp-any-any.txt`, `.stripped.txt` | `permit igmp any any ?` inside `ip access-list extended CV_IGMP` | 20:19:53.101 to 20:19:55.903 |
| `ios_acl_ipv4_igmp_words.txt` | `.../P2__ios__003__show-ip-access-lists-cv-igmp.txt` | `show ip access-lists CV_IGMP` | 20:20:45.063 to 20:20:45.334 |
| `ios_acl_config_igmp_words.txt` | `.../P2__ios__004__section-cv-igmp.txt` | `show running-config \| section CV_IGMP` | 20:20:45.335 to 20:20:45.787 |
| `ios_acl_ipv4_igmp_numbers.txt` | `.../P2__ios__005__show-ip-access-lists-cv-igmpn.txt` | `show ip access-lists CV_IGMPN` | 20:20:51.214 to 20:20:51.515 |
| `ios_acl_config_igmp_numbers.txt` | `.../P2__ios__006__section-cv-igmpn.txt` | `show running-config \| section CV_IGMPN` | 20:20:51.516 to 20:20:52.005 |
| `ios_acl_igmp_config_log.txt` | `igmp-capture-2026-09-28/config-log.md` | the configuration transcript: CV_IGMP by word, CV_IGMPN by number, then their removal | 20:19:52.553 to 20:20:53.099 |

What it shows. The help lists five type words and `<0-15>`. Entered as words, `dvmrp`,
`host-query`, `host-report`, `pim` and `trace` print as 3, 1, 2, 4 and 5 in both reads.
The numbers 0 to 15 print unchanged; 34 is refused. The ios_acls argspec words
`v1host-report`, `v2host-report`, `v2leave-group`, `v3host-report`, `mtrace-resp` and
`mtrace-route` are refused with `% Invalid input detected at '^' marker.` So 17.06.05
cannot match IGMPv3 reports (type 0x22) by type. The IGMP stripped help file ends with one
more line end than the port help files; the test allows for it.

### Derived tables

Computed from the files above, not device output. `test_ios_acl_tables.py` regenerates
each one from those fixtures and requires a byte-for-byte match, and
`bindings/ios_acl_tables.py` must equal them.

| File | Source |
|---|---|
| `ios_acl_names_tcp.tsv` | `ios-port-capture-2026-09-29/derived/tcp-port-names.tsv` |
| `ios_acl_names_udp.tsv` | `ios-port-capture-2026-09-29/derived/udp-port-names.tsv` |
| `ios_acl_names_icmp.tsv` | `ios-port-capture-2026-09-29/derived/icmp-names.tsv` |
| `ios_acl_names_igmp.tsv` | derived here from the help, the transcript and `ios_acl_ipv4_igmp_words.txt` |

## EOS BGP administrative shutdown, 2026-09-27 day 0

Copied byte for byte from raw files under `lab-cert-2026-09-27/day0/`. The day 0 lab
report, item 3, identifies eos-01 and the comparison.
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


## Record-age histories from 2026-09-27

The chain, rebirth, young and refute neighbor-detail fixtures are byte-exact IOS reads
from the local and far-end OSPF clear experiments. `ospf_record_age_timing.json` records
the source path, SHA-256 and original UTC read brackets from each burst timing log.
The chain is 026, 032, 038, 044; the schedule-valid refutation case is 019, 025, 032.
The rebirth has equal counters. The young records test the uncertainty at age zero.
These captures certify record incarnation, independently of adjacency state.


## ACL numeric read-back, 2026-09-27 post captures

Copied byte for byte from `lab-cert-2026-09-27/post/`. IOS XE 17.06.05 and
cEOS 4.32.0F print TCP 514 as `cmd`, UDP 514 as `syslog`, and all 44 ICMP
message names. ICMP type 32 prints `mobile-redirect` on IOS and
`mobile-host-redirect` on EOS. EOS JSON retains numeric protocol/type/code values.

| Fixture | Source | SHA-256 |
|---|---|---|
| `ios_acl_names_numeric.txt` | `ac3-ios_0.txt` | `bc71bc7ebffaca37f9b47502a10bbd264d43d5485baffbfc261081e74deaee13` |
| `eos_acl_names_numeric.json` | `ac3-eos_0.txt` | `20ed60a025d18645409b6a86b82c3ecb2cafee30f75ed2f29e0f6d08dd9e4468` |
| `eos_acl_names_numeric.txt` | `ac3-eos_1.txt` | `4f991309958043161548a525588d9279237a8121cb91cfe2e73a4e8f595fe19a` |

## EtherChannel static follow-up captures, 2026-10-07

These complete the earlier static grammar. The source names and SHA-256 hashes also
appear in `lag_registered/provenance.json`. Configuration fixtures in that directory
retain interface blocks only, with the extraction declared in the manifest.

| Fixture | Source | Device | Meaning | SHA-256 |
| --- | --- | --- | --- | --- |
| `lag_registered/ios_static_1.txt` | `lg4x-ios_1.txt` | ios-01 | Static member with blank protocol column | `407ae62d86c645b0a62c95aa5ff982a5451460ea0e14200ced1c78d04d133b84` |
| `lag_registered/eos_static_1.txt` | `lg4-eos_1.txt` | eos-01 | Static member with protocol static without lacpMode | `3af5a161c4853711825754b2fc6c1b1d4cbddf99abd1b2407f49e5c3904bb6c5` |

## Interface attachment verification captures

The A3 captures below are byte copies from ios-01, c8000v IOS XE 17.06.05,
2026-10-07. The include command selects interface headers, IPv4 access-group lines
and IPv6 traffic-filter lines. The parser retains only four typed slots.

| Fixture | Source capture | Command and meaning |
| --- | --- | --- |
| `ios_acl_attachment_a3_before.txt` | A3 `ac1-before_0.txt` | `show running-config \| include ^interface\|ip access-group\|ipv6 traffic-filter`; no attachments |
| `ios_acl_attachment_a3_after.txt` | A3 `ac1-after_0.txt` | Same command; Gi3 has CV_IN in and CV6_IN in; Gi4 has CV_NODEF in and CV_IN out |

A3 `ac1-apply.txt` records the accepted CLI. CV_NODEF is an undefined list: IOS
accepts the attachment and an undefined list passes all traffic. The bound claim
checks the slot name, not whether the list exists or filters traffic. The A3
`ac1-after_1.txt` and `ac1-after_2.txt` operational reads show Gi3 and Gi4
administratively down with Internet protocol processing disabled;
`ac1-after_3.txt` has no IPv6 interface output. These reads do not prove filtering.

The following are byte copies from vEOS-lab 4.36.1F, 2026-09-28. Each source
capture directory has a `timing.tsv` with the command and UTC bracket.

| Fixture | Source capture | Command and meaning |
| --- | --- | --- |
| `eos_interfaces_section_veos_pe9s.txt` | P-E9s `rc-section-interface-anchored.txt` | `show running-config section ^interface`; Ethernet2 is a switchport with V4 and V6 in |
| `eos_acl_ipv6_summary_veos_pe9s.json` | P-E9s `ipv6-acl-summary.json` | `show ipv6 access-lists summary \| json`; V6 is configured and active on Ethernet2 |
| `eos_interfaces_section_veos_ne4.txt` | N-E4 `rc-section-interface-anchored.txt` | Interface projection; V4 direction flipped |
| `eos_acl_ipv4_summary_veos_ne4.json` | N-E4 `ip-acl-summary.json` | `show ip access-lists summary \| json`; flipped direction |
| `eos_acl_ipv6_summary_veos_ne4.json` | N-E4 `ipv6-acl-summary.json` | `show ipv6 access-lists summary \| json`; paired IPv6 summary |
| `eos_interfaces_section_veos_ne5.txt` | N-E5 `rc-section-interface-anchored.txt` | Interface projection; V4 moved to Ethernet2 |
| `eos_acl_ipv4_summary_veos_ne5.json` | N-E5 `ip-acl-summary.json` | `show ip access-lists summary \| json`; wrong interface |
| `eos_acl_ipv6_summary_veos_ne5.json` | N-E5 `ipv6-acl-summary.json` | `show ipv6 access-lists summary \| json`; paired IPv6 summary |

The existing P-E9s IPv4 summary and the newly paired IPv6 summary both list
Ethernet2 in `activeIngressIntfs`. The measured switchport case therefore passes
activation; it is not an inactive capture. P-E9u lists undefined attachments in
interface configuration and omits them from summaries. Those occupied slots are
inactive. MA gathered returns interface names only and misses the attachments
visible in the device reads.

A4 on cEOS 4.32.0F cannot certify attachment verification. Its saved
`ac2-a-apply.txt` (Loopback103) records `% Invalid input`; `ac2-b-apply.txt` and
`ac2-c-apply.txt` (Ethernet3, routed and switchport) record
`% Unavailable command (not supported on this hardware platform)`. The paired
`ac2-a_0.txt`, `ac2-b_0.txt`, `ac2-c_0.txt` summary reads have empty attachment
lists. The parser captures above do not replace a successful capture on the
deployed vEOS. EOS attachment verification remains uncertified until that capture.
| `ios_interfaces_po5_etherchannel_static.txt` | `lg4x-ios_3.txt` | ios-01 | `show interfaces Port-channel5 etherchannel`, 2026-10-07 01:27:01.404185 to 01:27:01.525175 UTC, same round as `lag_registered/ios_static_0.txt` to `_2.txt`: static Gi3 in the active list, no `LACP Mode` line; byte identical | `e6501a2b5d7d724ed5f27a76dafb89a6ef766fe52be50f4fba1a6cd4f3f9e6ad` |

## IOS bundle LACP interface projection

`ios_interfaces_section_po5_lacp.txt` combines the exact Port-channel5 block from
`s5-5__ios__019__s5-5-after-full-17-show-running-config-interface-port-channel5.txt`
(c8000v IOS XE 17.06.05, 2026-09-28, `show running-config interface Port-channel5`)
with the exact GigabitEthernet3 block from `ios_interfaces_section_ni6.txt`.
`ios_interfaces_section_po5_max_bundle.txt` uses the same member block and the
Port-channel5 block from
`s5-4__ios__019__s5-4-after-full-17-show-running-config-interface-port-channel5.txt`.
Only command framing outside the interface block is removed. These are composed
section fixtures, not captures of one simultaneous read. The first has both LACP
lines; the second has only `lacp max-bundle 1`.

## OpenShift RouteAdvertisements delete, lifecycle a, 2026-10-05

`tests/unit/fixtures/cluster/lifecycle-a-*.json` are three API-body snapshots of the single-node
OpenShift lab cluster (`sno`) after `oc delete routeadvertisements default` at
2026-10-05T21:29:50.938Z (capture `lifecycle-a-ra-delete-recreate`, kept with the lab records).
Every object is copied from the recorded watch streams of that capture (`watch-ra.json`,
`watch-frrconfiguration.json`, `watch-frrnodestate.json`, `watch-bgpsessionstate.json`) without
`metadata.managedFields`, as in the committed baseline. Each snapshot is the cluster between two
recorded watch events:

| Fixture | Between | RouteAdvertisements | FRRConfigurations | FRRNodeState `sno` |
|---|---|---|---|---|
| `lifecycle-a-generated-remaining` | RouteAdvertisements DELETED (resourceVersion 206037) and generated object DELETED (206038) | none | `provider-eos`, `ovnk-generated-fb78v` | 189817, carries `network 10.128.0.0/23` |
| `lifecycle-a-nodestate-lagging` | 206038 and FRRNodeState MODIFIED (206065) | none | `provider-eos` | 189817, carries the network |
| `lifecycle-a-after-delete` | 206065 and the recreate (206121) | none | `provider-eos` | 206065, without the network |

The BGPSessionState `sno-6sctt` (189846) did not change during the capture. The nodes and the two
cluster identity bodies are the baseline fixture's, which is the same cluster before the delete
(its objects carry the uid and resourceVersion of the watch ADDED events). The list envelopes
(`v1` `List`, empty list `resourceVersion`) follow the committed fixtures; they are not recorded
bodies. `tests/unit/test_cluster_advertisement.py` builds the absent task from the recorded
`T03` delete in `cluster/intake-01-k8s-definition.json` with its check-mode flag cleared, because
a non-check-mode delete with an inline definition (K-abs) is not captured yet. The recorded `T04`
delete by name is used as recorded. Its Status uid (`311a2bd4-...`) and the committed baseline's
`default` uid (`bbfe8e21-...`) come from different lab sessions, so the pair as committed is the
case where no object read before the change matches the delete. The tests that need the match
patch the baseline `default` to carry T04's uid and say so in their docstrings. The tests that
name hosts in a node selector (`kubernetes.io/hostname In [...]`) edit the recorded definitions
and returned objects; they are synthetic.

## OSPFv3 captures, 2026-10-07

Nine fixtures, all byte-for-byte copies of raw files under `lab-cert-2026-09-27/post/`. The
capture helper removed the command echo and the trailing prompt; nothing inside the output was
edited, including trailing spaces. `ospf_capture_provenance.json` records each file's SHA-256.

Devices: ios-01 (IOS-XE 17.06.05) and eos-01 (cEOS 4.32.0F). Setup (`op3-ios-apply.txt`,
`op3-eos-apply.txt`, about 01:30 UTC): `router ospfv3 1` with router id 10.100.255.1 and
`ospfv3 1 ipv6 area 0` on ios-01 GigabitEthernet3; `router ospfv3` with router id 10.100.255.2
and `ospfv3 ipv6 area 0.0.0.0` on eos-01 Ethernet2. eos-01 is the DR and ios-01 the BDR. The
`pr5-*` files were read at about 01:07 UTC, before that configuration, with no OSPFv3 process on
either device.

| File | Device | Command | Source | UTC read bracket |
|---|---|---|---|---|
| `ios_ospfv3_neighbor_detail.txt` | ios-01 | `show ipv6 ospf neighbor detail` | `op3-ios_0.txt` | 01:31:08.404470 to 01:31:08.545627 |
| `ios_ospfv3_interface.txt` | ios-01 | `show ipv6 ospf interface` | `op3-ios_1.txt` | 01:31:08.546227 to 01:31:08.687687 |
| `ios_ospfv3_neighbor_detail_ospfv3_form.txt` | ios-01 | `show ospfv3 neighbor detail` | `op3-ios_2.txt` | 01:31:08.688209 to 01:31:08.809248 |
| `ios_ospfv3_neighbor_detail_no_process.txt` | ios-01 | `show ipv6 ospf neighbor detail` | `pr5-ios_4.txt` (0 bytes) | 01:07:44.458396 to 01:07:44.579465 |
| `ios_ospfv3_interface_no_process.txt` | ios-01 | `show ipv6 ospf interface` | `pr5-ios_5.txt` (0 bytes) | 01:07:44.579980 to 01:07:44.700911 |
| `eos_ospfv3_neighbor.json` | eos-01 | `show ipv6 ospf neighbor \| json` | `op3x-eos_0.txt` | 01:31:22.598333 to 01:31:22.739882 |
| `eos_ospfv3_interface.json` | eos-01 | `show ipv6 ospf interface \| json` | `op3-eos_1.txt` | 01:31:12.368648 to 01:31:12.489656 |
| `eos_ospfv3_interface_no_process.json` | eos-01 | `show ipv6 ospf interface \| json` | `pr5-eos_5.txt` | 01:07:48.952640 to 01:07:49.073747 |
| `eos_ospfv3_neighbor_ospfv3_form.json` | eos-01 | `show ospfv3 neighbor \| json` | `op3x-eos_2.txt` | 01:31:22.902325 to 01:31:23.023228 |

The brackets come from `op3-ios_timing.tsv`, `op3x-eos_timing.tsv`, `op3-eos_timing.tsv`,
`pr5-ios_timing.tsv` and `pr5-eos_timing.tsv`.

What these captures certify:

- IOS neighbor detail opens with `OSPFv3 Router with ID (<id>) (Process ID 1)`. Each block
  starts `Neighbor <router id>` with no address, prints the neighbor's link-local address on a
  `Neighbor: interface-id N, link-local address ...` line, names the DR and BDR by router id, and
  prints the uptime as `hh:mm:ss` (grain 1). The `show ospfv3` forms print another header and
  are not read.
- IOS interface block for a BROADCAST interface in state BDR: the `Link Local Address ...,
  Interface ID N (ios-if-index)` line, `Area 0, Process ID 1, Instance ID 0, Router ID ...`,
  `Network Type BROADCAST, Cost: 1`, and DR and BDR lines with `local address`.
- IOS prints nothing at all for both reads when no OSPFv3 process runs.
- EOS has no OSPFv3 detail form: `show ipv6 ospf neighbor detail | json` is `% Invalid input`
  (`op3-eos_0.txt`, `pr5-eos_4.txt`). The brief form lists entries under
  `vrfs.default.instList.0.ospf3NeighborEntries` with `adjacencyState` `full`, the DR and BDR
  router ids, `areaId` and `details.stateTime`, and no `drState`, `interfaceAddress` or
  `numberOfStateChanges`. The interface form keys interfaces under `indices`, with a link-local
  `interfaceAddress`, `interfaceType` `broadcast`, state `dr` and `passive` false.
- EOS answers the interface read with `{"vrfs": {}}` when no OSPFv3 process runs.

This session covered one network type and one process in the default VRF. It supplied
no example of the `NdHHh` uptime form, a second process or a nondefault VRF. Later
October captures added the process reads and the IOS passive interface described below.

## molecule-2026-10-21

From the live Molecule run of 2026-10-21 (21:10 to 21:47 UTC) against the lab ios-01 (IOS-XE)
and eos-01 (EOS), with the collection built from `39a5952`, ansible-core 2.20.8, cisco.ios 11.4.2
and arista.eos 12.2.0. Nothing was edited.

- `bgp_neighbor_tasks.jsonl`: the four vendor task records from the first converge run of the
  shipped `bgp-neighbor` scenario (run `44558871cdd5bc0ae305bdf5b14c6c1c`), copied line for line
  from its `tasks.jsonl`. Each task ran on its own platform's router and was skipped by `when`
  on the other one, with its templated arguments unrendered.
- `swapped_order_eos.json` and `swapped_order_ios.json`: the status, failure codes, failed
  findings, summary, scope, preservation and run ID from the swapped-order evidence files.
  The address was set before the VRF join. EOS run `4edd975c3e6208a7c0540dce04093cdb`
  and IOS-XE run `5e3cbc1397c093444dc63daed52a4001` each failed with
  `EVIDENCE_UNAVAILABLE`. Each field is copied unchanged from its evidence file in
  `/tmp/mol-live-1/swapped/molecule/vrf-one-device/converg-artifacts/`.
- `ios_af_before.json`: the `before` array returned by cisco.ios 11.4.2 on the
  second diagnostic converge. It equals `after`. The source is the
  `Give the VRF its IPv4 family and route targets` result in the live run's
  `03-diag-ios-converge2.log`. The local vendor harness reads this array without
  changing it. It replaces device I/O, then runs the real module and config class.
- `swapped_replay_eos.json` and `swapped_replay_ios.json`: the full sealed plan
  and observation fragment from the same swapped-order runs. Each document is
  unchanged. Current code rejects their old membership rows. The local replay
  test explicitly copies them, rederives the membership rows, adds the already
  captured parent table to the interface dependencies, and reprojects EOS's
  retained `state: up` as `being_deleted: false`. No read round or obligation
  is added. These copies are synthetic current-contract projections, not new
  device evidence.

## Interface address claims

The new fixtures below exercise address removal. SYNTHETIC means a file combines
existing captured blocks. It is not a new device capture.

| File | Device and version | Command and source | UTC bracket and log | Meaning and remaining capture |
| --- | --- | --- | --- | --- |
| `vrf-captures-2026-09-28/LE5__eos__016__LE5-14-show-ip-interface-json.txt` | eos-01, cEOS 4.32.0F-36401836.4320F | `show ip interface \| json`, original LE5-14 bytes | 2026-09-28 02:03:19.423014 to 02:03:19.724946, `LE5-eos.log` | Loopback102 in CV_B holds `0.0.0.0/0` after the join removed `10.202.2.1`. |
| `vrf-captures-2026-10-07/interfaces-ios-lo102-unaddressed.txt` | SYNTHETIC from ios-01, IOS-XE 17.06.05 | `interfaces-ios.txt` with the Loopback102 block from `LI4__ios__021__LI4-a-running-lo102.txt`, `show running-config interface Loopback102` | Original block: 2026-09-28 01:53:38.324825 to 01:53:38.596221, `LI4-ios.log` | CV_B with `no ip address`. S1, the live example with address before join, must replace this combined interface read. |
| `vrf-captures-2026-10-07/interfaces-eos-lo102.txt` | SYNTHETIC from eos-01, cEOS 4.32.0F-36401836.4320F | `interfaces-eos.txt` plus the Loopback102 block from `LE5__eos__019__LE5-running-lo102.txt`, `show running-config interfaces Loopback102` | Original block: 2026-09-28 02:03:20.270090 to 02:03:20.541481, `LE5-eos.log` | CV_B without an address. S1 must replace this combined interface read. |

Address tests also use the published samples already attributed above.
`published_genie_ios_ip_interface.txt` prints the IOS secondary address.
`published_genie_ios_ipv6_interface.txt` prints global, EUI, tentative and
link-local forms. `published_nautobot_eos_onboarding.json`, under the key
`show ip interface | json`, prints two members of `secondaryIpsOrderedList`
on Ethernet5. No synthetic EOS secondary fixture is needed. V7 must confirm
populated secondary slots and replacement defaults on the supported devices.
I6 must confirm additional IOS IPv6 forms. E6 must supply the EOS IPv6 read.

The swapped-order Molecule tests build SYNTHETIC inputs at runtime. The IOS
interface block above and the LE5-14 EOS address record are copied from
Loopback102 in CV_B onto Loopback101 in CV_A. The IOS address read uses the
unaddressed Loopback102 block from LI4-a-16 with the same name change. The
tests retain CV_A's active family and route targets from the example reads,
and use the empty connected tables from LI3-down-08 and LE4-down-06.
These combined reads test the example's task order and verdict. S1 must
replace them with one complete live read set after the swapped-order run.

## BGP configuration read, `bgp_config/`

`bgp_config/provenance.json` gives each file's source capture file, both SHA-256 values
and the projection (byte-identical except where a capture comment header was removed). Devices:
ios-01 (c8000v, IOS XE 17.06.05), eos-01 (cEOS 4.32.0F), and ocplab-eos (cEOS 4.32.0F, the device
the BGP address-family captures used).

| Fixture | Device | Command | UTC read bracket | What it shows |
|---|---|---|---|---|
| `ios_no_default_ipv4.txt` | ios-01 | `show running-config \| section ^router bgp` | 2026-10-07 01:43:55.826601 to 01:43:56.046253 | `no bgp default ipv4-unicast`, an IPv6 neighbor printed in capitals, an IPv6 address family, an `address-family ipv6 vrf CVAF` block |
| `ios_summary_no_default_ipv4.txt` | ios-01 | `show bgp ipv4 unicast summary` | 01:43:56.049573 to 01:43:56.197460, the same session | the two activated neighbors only; 10.255.93.4 and the IPv6 neighbor are configured but not listed |
| `ios_vrf_address_family.txt` | ios-01 | `show running-config \| section ^router bgp` | 2026-10-07 01:36:30.145749 to 01:36:30.387282 | `no neighbor X activate`, and VRF neighbors inside `address-family ipv4 vrf CVAF` |
| `ios_multihop.txt` | ios-01 | `show running-config \| section router bgp` (unanchored; it printed the router bgp block only) | 2026-10-06 23:47:53.368279 to 23:47:53.671270 | `shutdown`, `ebgp-multihop` and `update-source` lines and no address family block |
| `eos_vrf_noif.txt` | ocplab-eos | `show running-config section router bgp` | 2026-10-05 21:32:56 (capture header) | default and `vrf CVAF` neighbors, `no neighbor X activate`, a shut neighbor, an IPv6 family in the VRF |
| `eos_vrf_families.txt` | eos-01 | `show running-config section router bgp` | 2026-10-07 01:41:32.929347 to 01:41:33.090742 | evpn, labeled-unicast and multicast families, an IPv6 neighbor in a VRF, and 10.255.92.6 printed only in an activation statement |
| `published_eos_module_global.txt` | arista.eos 12.2.0 unit-test sample (GPL-3.0) | the module's own `show running-config \| section bgp` | none | a `router ospf` block the broader filter prints before router bgp, two peer groups (one with a password line), a VRF block with no neighbor |

`eos_vrf_no_default_neighbors.txt` is SYNTHETIC. Its base is `eos_vrf_noif.txt`.
It removes the three default-VRF remote-as lines, the shutdown line for 192.168.126.10,
and the default IPv4 activation lines for 10.255.93.4 and 192.168.126.10.
The `vrf CVAF` block is unchanged. The provenance row lists all six removed lines.

`eos_with_new_vrf.txt` is SYNTHETIC. Its base is `eos_running_bgp_established.txt`.
It adds `vrf NEW` and `neighbor 10.255.95.1 remote-as 65001` inside that block.
The matching test summary renames the captured `CVAF` section in
`bgp_vrf/eos_established.json` to `NEW`; it is SYNTHETIC too.

`eos_peer_group_only.txt` is SYNTHETIC. Its base is `eos_running_bgp_established.txt`.
It adds `neighbor PG peer group`, `neighbor PG remote-as 65010`, and
`neighbor 10.9.9.9 peer group PG` inside the default router block.
The preservation test copies the captured established summary peer under 10.9.9.9
and sets its AS to 65010. That summary is SYNTHETIC.

No capture holds a `neighbor X password` line; the planted-secret tests add the lines to the
established captures and say so. `show running-config all | section router bgp` on eos-01
(capture `lab-cert-2026-09-27/close/r3-eos_2.txt`) prints `bgp log-neighbor-changes` and `bgp
default ipv4-unicast` among the defaults, which is why an EOS block that prints neither runs with
both on. Every ios-01 capture prints `bgp log-neighbor-changes`; the cisco.ios module's own
example shows the block printing nothing after `no bgp log-neighbor-changes`, which is the basis
for reading an absent line as off on IOS.

## OpenShift provider router reads, ocplab-eos, 2026-10-05 and 2026-10-13

`tests/unit/fixtures/cluster/router/` holds the router reads of the advertisement claim. Device:
cEOS `ocplab-eos` (`4.32.0F-36401836.4320F (engineering build)`, cEOSLab, from
`baseline-ceos-show-version.json`), the router the single-node OpenShift cluster peers with
(local AS 64512, router id 192.168.126.2; node 192.168.126.10, AS 64513, prefix 10.128.0.0/23).
Each read was taken with `sudo podman exec ocplab-eos Cli -p 15 -c "<command>"` on the lab host.
Every file is a byte copy of a raw capture kept with the lab records, or a byte range of one;
nothing inside the output was edited.

The 2026-10-05 and 2026-10-13 summary files are the answer to `show ip bgp summary | json`. The declared read is
`show ip bgp summary vrf default | json`; on EOS both print the default VRF section only, and the
tests feed these files as the declared read's answer. The 2026-10-13 R4 captures read the RIB with
`show ip route bgp | json`, not the declared `show ip route bgp detail | json` (the answers differ:
the detail form adds `routePriority`), so no RIB answer from that session is committed. Only lifecycle b uses the c1 path, received
and RIB files as the empty shape. R4 verdict tests now use the 2026-10-28 detail captures below.

### 2026-10-05 cases (the OpenShift capture set kept with the lab records)

Each case directory's `actions.txt` names the `snapshot` time; the four router reads were taken
one after another after it, before `teardown`. The baseline set was written before
`00-baseline-time.txt` (2026-10-05T21:27:59Z).

| Fixture | Source | SHA-256 | Command | UTC | Case |
| --- | --- | --- | --- | --- | --- |
| `baseline-summary.json` | `baseline-ceos-show_ip_bgp_summary.json` | `4b84073af18aa22c5da8d1979568d2c2f1d844cf31fb5593e94c4d369587dbed` | `show ip bgp summary \| json` | before 21:27:59 | baseline: RouteAdvertisements `default` accepted, prefix installed |
| `baseline-path.json` | `baseline-ceos-show_ip_bgp_10_128_0_0_23.json` | `a53cf3d6e9a24f5677a9539015a2a88a512a4d92feefa498b2cc9c2a83f3bd2c` | `show ip bgp 10.128.0.0/23 \| json` | before 21:27:59 | baseline: RouteAdvertisements `default` accepted, prefix installed |
| `baseline-received.json` | `baseline-ceos-show_ip_bgp_neighbors_192_168_126_10_received-routes.json` | `1d9c05b399203857afa864fea3d9372fd39532dd490adb578408ad4d719d5f6f` | `show ip bgp neighbors 192.168.126.10 received-routes \| json` | before 21:27:59 | baseline: RouteAdvertisements `default` accepted, prefix installed |
| `baseline-rib.json` | `baseline-ceos-show_ip_route_bgp_detail.json` | `13205b40c5e3f4c97c4f9b1fa600314c0d3734d18aa412e77683b1c1919cf49b` | `show ip route bgp detail \| json` | before 21:27:59 | baseline: RouteAdvertisements `default` accepted, prefix installed |
| `c1-summary.json` | `case-c1-ra-selects-no-frrconfiguration/snap-ceos-show_ip_bgp_summary.json` | `f52a5a0b82bdf102a25fe47216f9c12ae40a155a81f121d28c5986c2c3a18856` | `show ip bgp summary \| json` | 21:42:49.146 to 21:42:58.617 | c1: RouteAdvertisements selects no FRRConfiguration |
| `c1-path.json` | `case-c1-ra-selects-no-frrconfiguration/snap-ceos-show_ip_bgp_10_128_0_0_23.json` | `efb6d9a73abdf82d6841c5f8b976197fff5f61c574c235e231e9bb518a3d4090` | `show ip bgp 10.128.0.0/23 \| json` | 21:42:49.146 to 21:42:58.617 | c1: RouteAdvertisements selects no FRRConfiguration |
| `c1-received.json` | `case-c1-ra-selects-no-frrconfiguration/snap-ceos-show_ip_bgp_neighbors_192_168_126_10_received-routes.json` | `efb6d9a73abdf82d6841c5f8b976197fff5f61c574c235e231e9bb518a3d4090` | `show ip bgp neighbors 192.168.126.10 received-routes \| json` | 21:42:49.146 to 21:42:58.617 | c1: RouteAdvertisements selects no FRRConfiguration |
| `c1-rib.json` | `case-c1-ra-selects-no-frrconfiguration/snap-ceos-show_ip_route_bgp_detail.json` | `689425eec9198e03ee4b95af79a54941b3de0c6feb15578e6aeac2190b157640` | `show ip route bgp detail \| json` | 21:42:49.146 to 21:42:58.617 | c1: RouteAdvertisements selects no FRRConfiguration |
| `c2-summary.json` | `case-c2-router-inbound-policy-rejects/snap-ceos-show_ip_bgp_summary.json` | `43bc52c717aa0fe1ffdb0889429d0030b53b047dc11397873a54695dcd9b12cc` | `show ip bgp summary \| json` | 21:44:46.545 to 21:44:55.884 | c2: router inbound policy denies the prefix |
| `c2-path.json` | `case-c2-router-inbound-policy-rejects/snap-ceos-show_ip_bgp_10_128_0_0_23.json` | `efb6d9a73abdf82d6841c5f8b976197fff5f61c574c235e231e9bb518a3d4090` | `show ip bgp 10.128.0.0/23 \| json` | 21:44:46.545 to 21:44:55.884 | c2: router inbound policy denies the prefix |
| `c2-received.json` | `case-c2-router-inbound-policy-rejects/snap-ceos-show_ip_bgp_neighbors_192_168_126_10_received-routes.json` | `de514fadcf13f701e7b9e0623b29076943f0f282c976045caa93a137fd4e9d6a` | `show ip bgp neighbors 192.168.126.10 received-routes \| json` | 21:44:46.545 to 21:44:55.884 | c2: router inbound policy denies the prefix |
| `c2-rib.json` | `case-c2-router-inbound-policy-rejects/snap-ceos-show_ip_route_bgp_detail.json` | `689425eec9198e03ee4b95af79a54941b3de0c6feb15578e6aeac2190b157640` | `show ip route bgp detail \| json` | 21:44:46.545 to 21:44:55.884 | c2: router inbound policy denies the prefix |
| `c3-summary.json` | `case-c3-frrconfiguration-wrong-peer-asn/snap-ceos-show_ip_bgp_summary.json` | `a1ebb6d84b26cf1aa451085fd0b794fe4f433cc4486acc36bf096d9ed9dfb338` | `show ip bgp summary \| json` | 21:56:15.452 to 21:56:29.660 | c3: FRRConfiguration neighbor ASN 64599 |
| `c3-path.json` | `case-c3-frrconfiguration-wrong-peer-asn/snap-ceos-show_ip_bgp_10_128_0_0_23.json` | `efb6d9a73abdf82d6841c5f8b976197fff5f61c574c235e231e9bb518a3d4090` | `show ip bgp 10.128.0.0/23 \| json` | 21:56:15.452 to 21:56:29.660 | c3: FRRConfiguration neighbor ASN 64599 |
| `c3-received.json` | `case-c3-frrconfiguration-wrong-peer-asn/snap-ceos-show_ip_bgp_neighbors_192_168_126_10_received-routes.json` | `efb6d9a73abdf82d6841c5f8b976197fff5f61c574c235e231e9bb518a3d4090` | `show ip bgp neighbors 192.168.126.10 received-routes \| json` | 21:56:15.452 to 21:56:29.660 | c3: FRRConfiguration neighbor ASN 64599 |
| `c3-rib.json` | `case-c3-frrconfiguration-wrong-peer-asn/snap-ceos-show_ip_route_bgp_detail.json` | `689425eec9198e03ee4b95af79a54941b3de0c6feb15578e6aeac2190b157640` | `show ip route bgp detail \| json` | 21:56:15.452 to 21:56:29.660 | c3: FRRConfiguration neighbor ASN 64599 |
| `c4-summary.json` | `case-c4-frrconfiguration-selects-no-node/snap-ceos-show_ip_bgp_summary.json` | `0f65038c307b7ba224e23197e19a47aa73ed6541a6a6c1ea86ef6ff040f83d84` | `show ip bgp summary \| json` | 21:58:51.840 to 21:59:00.947 | c4: FRRConfiguration selects no node |
| `c4-path.json` | `case-c4-frrconfiguration-selects-no-node/snap-ceos-show_ip_bgp_10_128_0_0_23.json` | `efb6d9a73abdf82d6841c5f8b976197fff5f61c574c235e231e9bb518a3d4090` | `show ip bgp 10.128.0.0/23 \| json` | 21:58:51.840 to 21:59:00.947 | c4: FRRConfiguration selects no node |
| `c4-received.json` | `case-c4-frrconfiguration-selects-no-node/snap-ceos-show_ip_bgp_neighbors_192_168_126_10_received-routes.json` | `efb6d9a73abdf82d6841c5f8b976197fff5f61c574c235e231e9bb518a3d4090` | `show ip bgp neighbors 192.168.126.10 received-routes \| json` | 21:58:51.840 to 21:59:00.947 | c4: FRRConfiguration selects no node |
| `c4-rib.json` | `case-c4-frrconfiguration-selects-no-node/snap-ceos-show_ip_route_bgp_detail.json` | `689425eec9198e03ee4b95af79a54941b3de0c6feb15578e6aeac2190b157640` | `show ip route bgp detail \| json` | 21:58:51.840 to 21:59:00.947 | c4: FRRConfiguration selects no node |
| `c5-summary.json` | `case-c5-ra-network-not-selected/snap-ceos-show_ip_bgp_summary.json` | `bedaf8c75535fd960afd58438b480da48e668b8fa111e86e7a9caaacae729604` | `show ip bgp summary \| json` | 22:00:52.355 to 22:01:01.809 | c5: network selector matches nothing |
| `c5-path.json` | `case-c5-ra-network-not-selected/snap-ceos-show_ip_bgp_10_128_0_0_23.json` | `efb6d9a73abdf82d6841c5f8b976197fff5f61c574c235e231e9bb518a3d4090` | `show ip bgp 10.128.0.0/23 \| json` | 22:00:52.355 to 22:01:01.809 | c5: network selector matches nothing |
| `c5-received.json` | `case-c5-ra-network-not-selected/snap-ceos-show_ip_bgp_neighbors_192_168_126_10_received-routes.json` | `efb6d9a73abdf82d6841c5f8b976197fff5f61c574c235e231e9bb518a3d4090` | `show ip bgp neighbors 192.168.126.10 received-routes \| json` | 22:00:52.355 to 22:01:01.809 | c5: network selector matches nothing |
| `c5-rib.json` | `case-c5-ra-network-not-selected/snap-ceos-show_ip_route_bgp_detail.json` | `689425eec9198e03ee4b95af79a54941b3de0c6feb15578e6aeac2190b157640` | `show ip route bgp detail \| json` | 22:00:52.355 to 22:01:01.809 | c5: network selector matches nothing |
| `c6-summary.json` | `case-c6-ra-egressip-only-no-egressips/snap-ceos-show_ip_bgp_summary.json` | `faa5558f627e5c239f89eb6b671b7a87bcb8fd7b13684a175df1aa13918cf925` | `show ip bgp summary \| json` | 22:02:15.247 to 22:02:28.364 | c6: EgressIP only, no EgressIPs |
| `c6-path.json` | `case-c6-ra-egressip-only-no-egressips/snap-ceos-show_ip_bgp_10_128_0_0_23.json` | `efb6d9a73abdf82d6841c5f8b976197fff5f61c574c235e231e9bb518a3d4090` | `show ip bgp 10.128.0.0/23 \| json` | 22:02:15.247 to 22:02:28.364 | c6: EgressIP only, no EgressIPs |
| `c6-received.json` | `case-c6-ra-egressip-only-no-egressips/snap-ceos-show_ip_bgp_neighbors_192_168_126_10_received-routes.json` | `efb6d9a73abdf82d6841c5f8b976197fff5f61c574c235e231e9bb518a3d4090` | `show ip bgp neighbors 192.168.126.10 received-routes \| json` | 22:02:15.247 to 22:02:28.364 | c6: EgressIP only, no EgressIPs |
| `c6-rib.json` | `case-c6-ra-egressip-only-no-egressips/snap-ceos-show_ip_route_bgp_detail.json` | `689425eec9198e03ee4b95af79a54941b3de0c6feb15578e6aeac2190b157640` | `show ip route bgp detail \| json` | 22:02:15.247 to 22:02:28.364 | c6: EgressIP only, no EgressIPs |
| `c7-summary.json` | `case-c7-ra-nodeselector-no-match/snap-ceos-show_ip_bgp_summary.json` | `22b518dc2026a6b6c1233d8f78f446dac3e069477fb77f8b69a23d608e0ee5b0` | `show ip bgp summary \| json` | 22:03:33.439 to 22:03:42.407 | c7: nodeSelector with PodNetwork |
| `c7-path.json` | `case-c7-ra-nodeselector-no-match/snap-ceos-show_ip_bgp_10_128_0_0_23.json` | `efb6d9a73abdf82d6841c5f8b976197fff5f61c574c235e231e9bb518a3d4090` | `show ip bgp 10.128.0.0/23 \| json` | 22:03:33.439 to 22:03:42.407 | c7: nodeSelector with PodNetwork |
| `c7-received.json` | `case-c7-ra-nodeselector-no-match/snap-ceos-show_ip_bgp_neighbors_192_168_126_10_received-routes.json` | `efb6d9a73abdf82d6841c5f8b976197fff5f61c574c235e231e9bb518a3d4090` | `show ip bgp neighbors 192.168.126.10 received-routes \| json` | 22:03:33.439 to 22:03:42.407 | c7: nodeSelector with PodNetwork |
| `c7-rib.json` | `case-c7-ra-nodeselector-no-match/snap-ceos-show_ip_route_bgp_detail.json` | `689425eec9198e03ee4b95af79a54941b3de0c6feb15578e6aeac2190b157640` | `show ip route bgp detail \| json` | 22:03:33.439 to 22:03:42.407 | c7: nodeSelector with PodNetwork |
| `c8-summary.json` | `case-c8-router-has-better-static-route/snap-ceos-show_ip_bgp_summary.json` | `1150cb3da703407a806ce9cf0f7a1e9b61b4bc5d73fd7ff4ef80be9d00226b43` | `show ip bgp summary \| json` | 22:04:38.002 to 22:04:47.418 | c8: router static route to Null0 for the prefix |
| `c8-path.json` | `case-c8-router-has-better-static-route/snap-ceos-show_ip_bgp_10_128_0_0_23.json` | `4a5b8e46f3efb9ef000c42426652e3c58d53f1a284a03aa6f631f4127ea077a5` | `show ip bgp 10.128.0.0/23 \| json` | 22:04:38.002 to 22:04:47.418 | c8: router static route to Null0 for the prefix |
| `c8-received.json` | `case-c8-router-has-better-static-route/snap-ceos-show_ip_bgp_neighbors_192_168_126_10_received-routes.json` | `1d9c05b399203857afa864fea3d9372fd39532dd490adb578408ad4d719d5f6f` | `show ip bgp neighbors 192.168.126.10 received-routes \| json` | 22:04:38.002 to 22:04:47.418 | c8: router static route to Null0 for the prefix |
| `c8-rib.json` | `case-c8-router-has-better-static-route/snap-ceos-show_ip_route_bgp_detail.json` | `689425eec9198e03ee4b95af79a54941b3de0c6feb15578e6aeac2190b157640` | `show ip route bgp detail \| json` | 22:04:38.002 to 22:04:47.418 | c8: router static route to Null0 for the prefix |
| `c9-summary.json` | `case-c9-frr-pod-restart/snap-ceos-show_ip_bgp_summary.json` | `e3d483b1dcb250efcac15b5c3649e5641fc16d2863d9b39922b5a01858e70cb8` | `show ip bgp summary \| json` | 22:07:47.662 to 22:07:58.014 | c9: frr-k8s pod restarted, after recovery |
| `c9-path.json` | `case-c9-frr-pod-restart/snap-ceos-show_ip_bgp_10_128_0_0_23.json` | `b2d89d4ae00196a66f5afba3f3e398f41f74e6d5fd0ef051ebcbfac786878640` | `show ip bgp 10.128.0.0/23 \| json` | 22:07:47.662 to 22:07:58.014 | c9: frr-k8s pod restarted, after recovery |
| `c9-received.json` | `case-c9-frr-pod-restart/snap-ceos-show_ip_bgp_neighbors_192_168_126_10_received-routes.json` | `1d9c05b399203857afa864fea3d9372fd39532dd490adb578408ad4d719d5f6f` | `show ip bgp neighbors 192.168.126.10 received-routes \| json` | 22:07:47.662 to 22:07:58.014 | c9: frr-k8s pod restarted, after recovery |
| `c9-rib.json` | `case-c9-frr-pod-restart/snap-ceos-show_ip_route_bgp_detail.json` | `13205b40c5e3f4c97c4f9b1fa600314c0d3734d18aa412e77683b1c1919cf49b` | `show ip route bgp detail \| json` | 22:07:47.662 to 22:07:58.014 | c9: frr-k8s pod restarted, after recovery |
| `c10-summary.json` | `case-c10-ra-spec-update-generation/snap-ceos-show_ip_bgp_summary.json` | `41c9990f3d8045c843ba70dd63159e2957b87ce722431dec0efade865708a5c9` | `show ip bgp summary \| json` | 22:08:36.251 to 22:08:48.320 | c10: RouteAdvertisements spec patched, after status caught up |
| `c10-path.json` | `case-c10-ra-spec-update-generation/snap-ceos-show_ip_bgp_10_128_0_0_23.json` | `b2d89d4ae00196a66f5afba3f3e398f41f74e6d5fd0ef051ebcbfac786878640` | `show ip bgp 10.128.0.0/23 \| json` | 22:08:36.251 to 22:08:48.320 | c10: RouteAdvertisements spec patched, after status caught up |
| `c10-received.json` | `case-c10-ra-spec-update-generation/snap-ceos-show_ip_bgp_neighbors_192_168_126_10_received-routes.json` | `1d9c05b399203857afa864fea3d9372fd39532dd490adb578408ad4d719d5f6f` | `show ip bgp neighbors 192.168.126.10 received-routes \| json` | 22:08:36.251 to 22:08:48.320 | c10: RouteAdvertisements spec patched, after status caught up |
| `c10-rib.json` | `case-c10-ra-spec-update-generation/snap-ceos-show_ip_route_bgp_detail.json` | `13205b40c5e3f4c97c4f9b1fa600314c0d3734d18aa412e77683b1c1919cf49b` | `show ip route bgp detail \| json` | 22:08:36.251 to 22:08:48.320 | c10: RouteAdvertisements spec patched, after status caught up |
| `lifecycle-b-summary.json` | `lifecycle-b-ceos-neighbor-shutdown/during-ceos-bgp-summary.json` | `00516a3b51326a5bd310c59f059f81a99eb77003241efc1b44b739a02023c9c3` | `show ip bgp summary \| json` | between shutdown-returned 21:32:10.432 and noshutdown 21:33:15.674 (`actions.txt`) | lifecycle b: `neighbor 192.168.126.10 shutdown` on the router; a second peer 10.255.93.3 Idle, reason NoInterface |

### 2026-10-13 capture R4 (the `ocp/` directory of the 2026-10-13 lab session, operator log section 3.2)

`tools/r4.sh` ran one Cli session with six commands: `show clock | json`, `show ip bgp summary |
json`, `show ip bgp 10.128.0.0/23 | json`, `show ip bgp neighbors 192.168.126.10 received-routes |
json`, `show ip route bgp | json`, `show clock | json`. Each fixture is one JSON answer from that
output, cut at its first and last byte with the following newline; the byte range is given. The UTC
bracket is the host's `host before` and `host after` lines around the session.

| Fixture | Source and bytes | SHA-256 | Command | UTC | State |
| --- | --- | --- | --- | --- | --- |
| `r4-1-summary.json` | `R4-1-after-delete.txt` bytes 394 to 1091 | `8ea0ce10d91641b39e71e88316a78e3cab807aa874a930b7fa365d11b0f5413c` | `show ip bgp summary \| json` | 2026-10-13 21:39:46.722490 to 21:39:47.205599 | after `oc delete routeadvertisements default` (21:38:59.568 to 21:39:00.641): session Established, prefixReceived 0 |
| `r4-1-path.json` | `R4-1-after-delete.txt` bytes 1091 to 1279 | `efb6d9a73abdf82d6841c5f8b976197fff5f61c574c235e231e9bb518a3d4090` | `show ip bgp 10.128.0.0/23 \| json` | 2026-10-13 21:39:46.722490 to 21:39:47.205599 | after `oc delete routeadvertisements default` (21:38:59.568 to 21:39:00.641): session Established, prefixReceived 0 |
| `r4-1-received.json` | `R4-1-after-delete.txt` bytes 1279 to 1467 | `efb6d9a73abdf82d6841c5f8b976197fff5f61c574c235e231e9bb518a3d4090` | `show ip bgp neighbors 192.168.126.10 received-routes \| json` | 2026-10-13 21:39:46.722490 to 21:39:47.205599 | after `oc delete routeadvertisements default` (21:38:59.568 to 21:39:00.641): session Established, prefixReceived 0 |
| `r4-3-summary.json` | `R4-3-after-shutdown.txt` bytes 394 to 1136 | `751d237b337b774fbc5a025f6dc4cb1efa83bb424585791a6345cc366a939df6` | `show ip bgp summary \| json` | 2026-10-13 21:44:27.941421 to 21:44:28.546912 | after `neighbor 192.168.126.10 shutdown` (21:44:11.51 to 21:44:11.91): peerState Idle, reason Admin |
| `r4-3-path.json` | `R4-3-after-shutdown.txt` bytes 1136 to 1324 | `efb6d9a73abdf82d6841c5f8b976197fff5f61c574c235e231e9bb518a3d4090` | `show ip bgp 10.128.0.0/23 \| json` | 2026-10-13 21:44:27.941421 to 21:44:28.546912 | after `neighbor 192.168.126.10 shutdown` (21:44:11.51 to 21:44:11.91): peerState Idle, reason Admin |
| `r4-3-received.json` | `R4-3-after-shutdown.txt` bytes 1324 to 1512 | `efb6d9a73abdf82d6841c5f8b976197fff5f61c574c235e231e9bb518a3d4090` | `show ip bgp neighbors 192.168.126.10 received-routes \| json` | 2026-10-13 21:44:27.941421 to 21:44:28.546912 | after `neighbor 192.168.126.10 shutdown` (21:44:11.51 to 21:44:11.91): peerState Idle, reason Admin |
| `r4-4-summary.json` | `R4-4-after-no-shutdown.txt` bytes 394 to 1091 | `4040a89bf6e4fc8a65f9cef30948b5aa13f87130468cd23db36411a03a43bb8e` | `show ip bgp summary \| json` | 2026-10-13 21:44:54.521252 to 21:44:55.072600 | after `no neighbor 192.168.126.10 shutdown` (21:44:29.63 to 21:44:30.13): Established, prefix present again |
| `r4-4-path.json` | `R4-4-after-no-shutdown.txt` bytes 1091 to 3764 | `a7059526d50ddfa12ad0845d408ecb0f5b0da8d91eac5f4340572a4086305763` | `show ip bgp 10.128.0.0/23 \| json` | 2026-10-13 21:44:54.521252 to 21:44:55.072600 | after `no neighbor 192.168.126.10 shutdown` (21:44:29.63 to 21:44:30.13): Established, prefix present again |
| `r4-4-received.json` | `R4-4-after-no-shutdown.txt` bytes 3764 to 5612 | `1d9c05b399203857afa864fea3d9372fd39532dd490adb578408ad4d719d5f6f` | `show ip bgp neighbors 192.168.126.10 received-routes \| json` | 2026-10-13 21:44:54.521252 to 21:44:55.072600 | after `no neighbor 192.168.126.10 shutdown` (21:44:29.63 to 21:44:30.13): Established, prefix present again |

R4-1 path and received are byte-identical to the c1 files; R4-4 received is byte-identical to the
baseline file. R4-2 from this older capture is not committed: it repeats the baseline state. The
`rib_other_nexthop` case (a BGP RIB entry via another next hop) was never run on the lab; its
test edits the parsed baseline RIB value and says so.


### 2026-10-28 R4 detail captures

Device: ocplab-eos, cEOS 4.32.0F. All four commands match the declared reads.
Each fixture is an unchanged byte range (zero-based, end exclusive) of the named capture.
UTC brackets are the host before/after lines for the four-command session.
The after-delete read follows a 10 s settle; an earlier read still showed the route.
The 2026-10-13 fixtures above remain as historical evidence.

| Fixture | Source | SHA-256 | Command | Host UTC bracket | Case |
| --- | --- | --- | --- | --- | --- |
| `r4-detail-0-summary.json` | `R4-0-before.txt` bytes 45 to 744 | `25bc098db8d62ba0fac20b01a5f6e3d8be313d36c298098c89427d47f215b397` | `show ip bgp summary vrf default \| json` | 2026-10-28T17:07:13.567106+00:00 to 2026-10-28T17:07:13.992718+00:00 | before |
| `r4-detail-0-path.json` | `R4-0-before.txt` bytes 744 to 3417 | `396b415dcebf9251ad2eb3b112cc7de8b4ab88a608a0e3472afb10443e76418e` | `show ip bgp 10.128.0.0/23 \| json` | 2026-10-28T17:07:13.567106+00:00 to 2026-10-28T17:07:13.992718+00:00 | before |
| `r4-detail-0-received.json` | `R4-0-before.txt` bytes 3417 to 5265 | `1d9c05b399203857afa864fea3d9372fd39532dd490adb578408ad4d719d5f6f` | `show ip bgp neighbors 192.168.126.10 received-routes \| json` | 2026-10-28T17:07:13.567106+00:00 to 2026-10-28T17:07:13.992718+00:00 | before |
| `r4-detail-0-rib.json` | `R4-0-before.txt` bytes 5265 to 6193 | `13205b40c5e3f4c97c4f9b1fa600314c0d3734d18aa412e77683b1c1919cf49b` | `show ip route bgp detail \| json` | 2026-10-28T17:07:13.567106+00:00 to 2026-10-28T17:07:13.992718+00:00 | before |
| `r4-detail-1-summary.json` | `R4-1-after-delete.txt` bytes 45 to 744 | `7b638e34c1e8dffaced7cdf33f304f30b83e1adbb47116512799b596acb4c094` | `show ip bgp summary vrf default \| json` | 2026-10-28T17:08:00.623692+00:00 to 2026-10-28T17:08:00.990669+00:00 | after-delete |
| `r4-detail-1-path.json` | `R4-1-after-delete.txt` bytes 744 to 932 | `efb6d9a73abdf82d6841c5f8b976197fff5f61c574c235e231e9bb518a3d4090` | `show ip bgp 10.128.0.0/23 \| json` | 2026-10-28T17:08:00.623692+00:00 to 2026-10-28T17:08:00.990669+00:00 | after-delete |
| `r4-detail-1-received.json` | `R4-1-after-delete.txt` bytes 932 to 1120 | `efb6d9a73abdf82d6841c5f8b976197fff5f61c574c235e231e9bb518a3d4090` | `show ip bgp neighbors 192.168.126.10 received-routes \| json` | 2026-10-28T17:08:00.623692+00:00 to 2026-10-28T17:08:00.990669+00:00 | after-delete |
| `r4-detail-1-rib.json` | `R4-1-after-delete.txt` bytes 1120 to 1377 | `689425eec9198e03ee4b95af79a54941b3de0c6feb15578e6aeac2190b157640` | `show ip route bgp detail \| json` | 2026-10-28T17:08:00.623692+00:00 to 2026-10-28T17:08:00.990669+00:00 | after-delete |
| `r4-detail-2-summary.json` | `R4-2-after-recreate.txt` bytes 45 to 744 | `5e76c9fd4b15b4152ecff1160838ca88fe1c76d7cc0bc38f4897cf3261cc196b` | `show ip bgp summary vrf default \| json` | 2026-10-28T17:08:23.646880+00:00 to 2026-10-28T17:08:24.001123+00:00 | after-recreate |
| `r4-detail-2-path.json` | `R4-2-after-recreate.txt` bytes 744 to 3417 | `4fd339b042e22164d08cb6a6e8a13c3b8a76dc393671027621e1cef9f391960c` | `show ip bgp 10.128.0.0/23 \| json` | 2026-10-28T17:08:23.646880+00:00 to 2026-10-28T17:08:24.001123+00:00 | after-recreate |
| `r4-detail-2-received.json` | `R4-2-after-recreate.txt` bytes 3417 to 5265 | `1d9c05b399203857afa864fea3d9372fd39532dd490adb578408ad4d719d5f6f` | `show ip bgp neighbors 192.168.126.10 received-routes \| json` | 2026-10-28T17:08:23.646880+00:00 to 2026-10-28T17:08:24.001123+00:00 | after-recreate |
| `r4-detail-2-rib.json` | `R4-2-after-recreate.txt` bytes 5265 to 6193 | `13205b40c5e3f4c97c4f9b1fa600314c0d3734d18aa412e77683b1c1919cf49b` | `show ip route bgp detail \| json` | 2026-10-28T17:08:23.646880+00:00 to 2026-10-28T17:08:24.001123+00:00 | after-recreate |
| `r4-detail-3-summary.json` | `R4-3-after-shutdown.txt` bytes 45 to 789 | `a87000a232ec4dd81e8704a3bf45b874044d4279651d88dc576d224ad402f025` | `show ip bgp summary vrf default \| json` | 2026-10-28T17:08:49.551084+00:00 to 2026-10-28T17:08:49.920489+00:00 | after-shutdown |
| `r4-detail-3-path.json` | `R4-3-after-shutdown.txt` bytes 789 to 977 | `efb6d9a73abdf82d6841c5f8b976197fff5f61c574c235e231e9bb518a3d4090` | `show ip bgp 10.128.0.0/23 \| json` | 2026-10-28T17:08:49.551084+00:00 to 2026-10-28T17:08:49.920489+00:00 | after-shutdown |
| `r4-detail-3-received.json` | `R4-3-after-shutdown.txt` bytes 977 to 1165 | `efb6d9a73abdf82d6841c5f8b976197fff5f61c574c235e231e9bb518a3d4090` | `show ip bgp neighbors 192.168.126.10 received-routes \| json` | 2026-10-28T17:08:49.551084+00:00 to 2026-10-28T17:08:49.920489+00:00 | after-shutdown |
| `r4-detail-3-rib.json` | `R4-3-after-shutdown.txt` bytes 1165 to 1422 | `689425eec9198e03ee4b95af79a54941b3de0c6feb15578e6aeac2190b157640` | `show ip route bgp detail \| json` | 2026-10-28T17:08:49.551084+00:00 to 2026-10-28T17:08:49.920489+00:00 | after-shutdown |
| `r4-detail-4-summary.json` | `R4-4-after-no-shutdown.txt` bytes 45 to 744 | `c3924d9c811c39e6a4b2cbb94e7ba40546b26a2151bd21cf093f0f6983c4054c` | `show ip bgp summary vrf default \| json` | 2026-10-28T17:09:15.938095+00:00 to 2026-10-28T17:09:16.377998+00:00 | after-no-shutdown |
| `r4-detail-4-path.json` | `R4-4-after-no-shutdown.txt` bytes 744 to 3417 | `9a3b47f6f90162cdf2b1bbcdf48e116b1531e3104543eb76482ba34ea1598b4e` | `show ip bgp 10.128.0.0/23 \| json` | 2026-10-28T17:09:15.938095+00:00 to 2026-10-28T17:09:16.377998+00:00 | after-no-shutdown |
| `r4-detail-4-received.json` | `R4-4-after-no-shutdown.txt` bytes 3417 to 5265 | `1d9c05b399203857afa864fea3d9372fd39532dd490adb578408ad4d719d5f6f` | `show ip bgp neighbors 192.168.126.10 received-routes \| json` | 2026-10-28T17:09:15.938095+00:00 to 2026-10-28T17:09:16.377998+00:00 | after-no-shutdown |
| `r4-detail-4-rib.json` | `R4-4-after-no-shutdown.txt` bytes 5265 to 6193 | `13205b40c5e3f4c97c4f9b1fa600314c0d3734d18aa412e77683b1c1919cf49b` | `show ip route bgp detail \| json` | 2026-10-28T17:09:15.938095+00:00 to 2026-10-28T17:09:16.377998+00:00 | after-no-shutdown |

## EOS VRF deletion, 2026-10-28

Device: eos-01, cEOS 4.32.0F. Command: `show vrf | json`. Exact device JSON slices from VE captures. UTC brackets come from capture headers.

| Fixture | Source | Host UTC bracket |
| --- | --- | --- |
| `vrf-captures-2026-10-28/VE-rest.json` | `VE-0-rest.txt` round None | 2026-10-28T17:04:08.776077+00:00 .. 2026-10-28T17:04:08.976781+00:00 |
| `vrf-captures-2026-10-28/VE-after-create.json` | `VE-2-after-create.txt` round None | 2026-10-28T17:04:33.514441+00:00 .. 2026-10-28T17:04:33.715061+00:00 |
| `vrf-captures-2026-10-28/VE-r016.json` | `VE-3-sample.txt` round 16 | 2026-10-28T17:05:03.512583+00:00 .. 2026-10-28T17:05:03.663249+00:00 |
| `vrf-captures-2026-10-28/VE-r017.json` | `VE-3-sample.txt` round 17 | 2026-10-28T17:05:04.512589+00:00 .. 2026-10-28T17:05:04.663336+00:00 |
| `vrf-captures-2026-10-28/VE-r018.json` | `VE-3-sample.txt` round 18 | 2026-10-28T17:05:05.512590+00:00 .. 2026-10-28T17:05:05.663349+00:00 |

## BGP graceful shutdown timer, `bgp_timer/`, 2026-11-17

Device ios-01 (c8000v, IOS XE 17.06.05). Each set of three files is one sample of one lab case:
the router bgp configuration (`show running-config | section router bgp`, unanchored; it printed
the router bgp block only), the summary (`show ip bgp summary`), and the neighbor detail
(`show ip bgp neighbors 10.100.0.2`). `bgp_timer/provenance.json` gives each file's source capture,
its UTC read bracket, the lab session log, both SHA-256 values and the projection. Every file is
the capture with its five-line comment header removed, and nothing else changed.

| Case | Source sample | What it shows |
|---|---|---|
| `direct_timer` | `c2b-timer_r02` | `neighbor 10.100.0.2 shutdown graceful 60 community 100`, 20 s later: no shutdown line, Established, timer running |
| `member_timer` | `c3a-timer_r02` (detail `_3`) | 10.100.0.2 as a member of CV-PG while the group's graceful line runs: no member shutdown line, Established, timer running |
| `family_timer` | `c5-timer_r02` (detail `_4`) | the same graceful line sent inside `address-family ipv4`: no shutdown line, Established, timer running |
| `near_expiry` | `c2b-timer_r05` | the direct timer with 7 s left: Established, timer running |
| `after_timer` | `c2b-timer_r08` | after the timer ended: a plain `neighbor 10.100.0.2 shutdown`, Idle (Admin), no timer line |
| `no_timer` | `c2-timer_r00` | Established with no shutdown line and no timer line, after the device refused a bare graceful line. It is a no-timer control, not a cancelled timer. |

`expired_detail.txt` (`c2b-timer_r06_3`, 10 s after `near_expiry`) shows the timer ended: the admin
line, `BGP state = Idle` and no timer line. `admin_detail.txt` (`c1-admin-full_0`) is a plain
shutdown, 25 s after it was sent.

The member and family cases use only the unfiltered detail captures; the filtered `c3a-timer_r02_2`
is not a fixture. No full detail capture of a cancelled timer exists: the cancel and clear reads
of that session (`c4b-d`, `c2b-clear`, `c4c-c`, `c5-clear`) were filtered. No capture shows what
the detail read prints for a neighbor that is not configured.

The tests also build SYNTHETIC inputs from these files and say so where they do: one changed line
in a detail (an unknown shutdown line, a second timer line, a cut record, another remote AS),
another neighbor address or remote AS in the header, and summary rows copied from the captured row
of 10.100.0.2 under other addresses. `tests/unit/bgp_detail.py` gives the BGP tests whose subject
is not the timer the `no_timer` detail, with only the header address and remote AS changed.

### IOS live projection migration, 2026-10-28

| Recording | Provenance and replacement |
| --- | --- |
| `molecule-2026-10-21/swapped_replay_ios.json` | Migrated on 2026-10-28 from live run `5e3cbc1397c093444dc63daed52a4001`. That run retained projections but no raw reads, so regeneration is impossible. `tests/unit/migrate_ios_live_replay.py` imports the current decoder's description digest function. The pre-migration fixture replaces both description values with the fixed `migrationdescriptioncanary` before commitment; the migrated recording therefore stores that canary's digest. Every other value is unchanged. The only stored hashes cover the unchanged plan and are checked with the current verifier; there are no observation witnesses to reseal. A live Molecule rerun before release replaces this migrated recording. |

## IOS Molecule recordings, 2026-11-17

`molecule-2026-11-17/` keeps the eight complete reconcile inputs (plans and
observation sets) from the IOS-XE 17.6.5 lab run. The captured task stream is not
kept, so planning is not replayed. The run used a collection built from a working
tree whose HEAD was `26914ea3`; the tree's cleanliness was not checked. The floor
setup used cisco.ios 11.4.2; the newest setup used 11.7.0. Each setup has clean converge, clean idempotence,
stray membership and address-before-join recordings.

Each fixture contains the original plan and observation fragments without edits,
plus the recorded status, failure codes, summary, scope and preservation report.
`provenance.json` lists the run IDs, opening times and hashes of the original plan,
observations, verdict, run metadata and seal, and the exported fixture hashes.
Source paths are relative to the local lab evidence store, which is not committed;
session details are in that session's operator log. The source recordings are retained.

The clean runs passed. Stray membership failed with `EVIDENCE_UNAVAILABLE` and
`STATE_MISMATCH`. Address-before-join failed with `STATE_MISMATCH`. Its floor and
newest live runs report three healthy and three not proven. No device output was invented
or changed for these fixtures. These plans predate verified-leaf proof metadata;
they do not establish that later contract. The October recordings remain unchanged.

## EOS ACL attachment on the deployed vEOS switch

The A4 capture ran on vEOS-lab 4.36.1F on October 13, 2026. The files
`eos_acl_ipv4_summary_veos_a4_*.json`, `eos_acl_ipv6_summary_veos_a4_*.json`
and `eos_interfaces_section_veos_a4_*.txt` retain the two ACL summary reads
and the interface configuration from each round. A4.1 attached IPv4 and IPv6
lists in both directions on routed Ethernet2. A4.2 also attached lists on
switchport Ethernet1. A4.4 configured undefined lists. The interface kept the
configuration, and the summaries showed no active binding for those lists.
The switch refused attachments on Loopback104 and Vlan104 in A4.5.

## OSPFv3 process and passive interface captures

On October 30, 2026 the O5c capture recorded `show ipv6 ospf` on ios-01 with
and without process 1. The O5d and O5c captures recorded `show ipv6 ospf | json`
on eos-01 before and after enabling OSPFv3 in the default VRF. Both populated
answers identify the router ID and backbone area. O5e recorded
`show ipv6 ospf interface` after IOS accepted a passive IPv6 interface.
O5d also recorded `show ipv6 ospf neighbor | json` on eos-01 before setup.
The empty VRF map is in `eos_ospfv3_neighbor_no_process.json`.
EOS refused both tested passive commands. The process and interface fixture names begin with
`ios_ospfv3_process`, `eos_ospfv3_process` and `ios_ospfv3_interface_passive`.
