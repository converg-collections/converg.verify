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
