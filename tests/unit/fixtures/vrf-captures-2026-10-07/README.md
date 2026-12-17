These are captured IOS XE 17.06.05 and cEOS 4.32.0F outputs from 2026-10-07.
`provenance.json` records byte-identical sources and hashes. No lab command was run to create this test directory.

The `vr1` detail reads show a plain import map, its replacement by a family import map, a plain export map, and both export maps together. The `vr2` reads show IPv6 routing disabled while the connected prefix remains listed. The `vr3` reads show Vlan100 in CV_A before and after an access port connects.

`interfaces-ios.txt` contains only the interface blocks, with their captured bytes unchanged, from `vrf-captures-2026-09-28/LI8-1__ios__008__ios_vrf_global-merged-both-rt-iread-06-show-running-config-vrf.txt`. `interfaces-eos.txt` uses the same extraction from `LE2__eos__062__LE2-04-show-running-config-section-vrf.txt`. These extracted blocks test the shared interface command's projection; they are not claimed as new captures of that command.

`ipv6-config-ios.txt` contains the lines of `interfaces-ios.txt` that IOS prints for `show running-config | include ^interface|ipv6 address`: each interface header and each line that contains `ipv6 address`, with their bytes unchanged. It stands in for that read in tests of this capture set. It is not a capture of the include command; the lab captures of that command are in `../ios-ipv6-2026-12-09`.

`default-interfaces-ios.txt` and `default-interfaces-eos.txt` contain the interface blocks from `lab-cert-2026-09-27/post/vr-end-ios.txt` and `vr-end-eos.txt`. Both are the captured full running configurations after restoration. The default-interface cases use these blocks to prove the absence of a VRF forwarding line.

The `post2` files are retained populated BGP and OSPF evidence. Those commands are not VRF table or interface reads. This pass cannot use them to prove a VRF definition, AF, or membership row. The original source's timing files identify their commands; the VRF report names this capture gap.

`leaf_inventory.json` lists the options for VRF and layer 3 interface modules. Each entry's `leaves` list holds the lowest tested version. The `versions` entries give the count and added options for cisco.ios 11.4.2, 11.7.0, 11.7.1 and 12.0.0 and arista.eos 12.2.0 and 12.3.0.

The 11.7.1 and 12.0.0 entries come from installed module argument definitions. Both have the same options as 11.7.0 for these four modules. The 11.7.1 source fingerprints match 11.7.0. Version 12.0.0 changes how the interface module handles the source interface and maximum transmission unit. These measurements add no device captures.

Tests compare each list with the installed module. An unmeasured version fails. The tests read legacy module options directly from the installed modules' argument definitions.
