These files come from the converg lab session of 2026-12-09, 19:51 to 19:56 UTC, on ios-01
(Cisco c8000v, IOS XE 17.06.05) with cisco.ios 11.4.2. Each run applied one
`cisco.ios.ios_l3_interfaces` task with state `replaced` to Loopback106, then converg verified it:

- `generated`: `ipv6 2001:db8:206::/64 eui: true`;
- `explicit`: `ipv6 2001:db8:206::10/64`;
- `link-local`: `ipv6 2001:db8:206::10/64` and `link_local fe80::206`.

The `.txt` files are raw captures. Each starts with one added line, `# source: <path>`, that names
the capture in the lab records. The lines after it are the capture file byte for byte: its own
header (device, command, UTC start and end) and, after `# ----`, the device output.

- `<run>-config.txt`: `show running-config | include ^interface|ipv6 address`, taken after the run.
- `<run>-ipv6-interface.txt`: `show ipv6 interface Loopback106`, taken after the run. converg itself
  sends `show ipv6 interface`, which also printed GigabitEthernet1; that block is not captured here.
- `pre-config.txt`: the same include read before the first run, when Loopback106 did not exist.

`<run>-recorded.json` holds what converg recorded in that run: the `cisco.ios.ios_l3_interfaces`
task record from `tasks.jsonl`, unchanged, and the values of the two reads this fix does not
change (`platform.interfaces` and `vrf.ip_interface`), copied from the observation file. `source`
names both files and `read_utc` gives the UTC window of each read.

No line in these files was written by hand. Tests that change a capture mark the change
SYNTHETIC beside it.
