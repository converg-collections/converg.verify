# Compatibility

converg is tested on these ansible-core and controller Python pairs:

| ansible-core | Python |
| --- | --- |
| 2.19 | 3.11, 3.12, 3.13 |
| 2.20 | 3.12, 3.13, 3.14 |
| 2.21 | 3.12, 3.13, 3.14 |

It is tested with these vendor collection versions:

| Collection | Lowest tested | Newest fingerprinted |
| --- | --- | --- |
| `ansible.netcommon` | 8.6.0 | 8.8.1 |
| `ansible.utils` | 6.0.3 | not fingerprinted |
| `cisco.ios` | 11.4.2 | 12.0.0 |
| `arista.eos` | 12.2.0 | 12.3.0 |
| `kubernetes.core` | 6.6.0 | 7.0.0 |

The lowest versions are pinned in `tests/requirements/collections-floor.yml`.
CI also installs the newest release of every collection on each run and every
week, so a vendor release that breaks converg shows up the week it appears.
A fingerprint is a hash of the vendor files that decide how an adapted module
behaves. `plugins/plugin_utils/vendor_fingerprints.json` lists every fingerprinted
release. `scripts/vendor_fingerprint.py compare` checks an installed release
against that list and names every vendor file that changed, for review.

The cisco.ios 12.0.0 checks cover module options and source files. See
[coverage](coverage.md) for the versions tested on devices. In 12.0.0,
`ios_bgp_global` rejects the old BGP Monitoring Protocol options
`bmp.server`, `bmp.server_options` and `neighbors[].bmp_activate.server`.
Use `bmp.servers` and `neighbors[].bmp_activate.servers` on that version.
Converg does not verify monitoring server settings.

The collection declares `ansible.netcommon` 8.6.0 or later. `arista.eos` 12.2.0
declares 8.5.2 or later but needs 8.6.0, so an older netcommon breaks
`arista.eos.eos_command`.

ansible-core 2.18 and earlier are not supported. The capture callback reads the
task result through an interface that ansible-core added in 2.19. From 2.21,
ansible-core no longer adds the `invocation` key to task results by default. When a
result has no `invocation`, the capture callback rebuilds the arguments of a claimed
task from the task itself, through the module's own argument spec and `no_log`
masking. On every supported ansible-core the callback records the values a task's
arguments rendered to, from any variable source. Inline vault values are never
stored: a claimed value taken directly from an inline vault variable is unclaimed
with reason `vaulted_value`.

The lab in `lab/` uses Cisco c8000v IOS-XE 17.06.05 and Arista cEOS 4.32.0F.
