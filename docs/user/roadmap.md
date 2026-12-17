# Roadmap

## v0.1.0: the first release

converg 0.1.0 verifies changes to BGP, VRFs, ACLs, OSPF, and EtherChannel with
LACP on Cisco IOS-XE and Arista EOS. OpenShift 4.22 route checks cover the
cluster only. The external router remains unchecked.
[Coverage and validation](coverage.md) lists what it verifies and which services
have live proof. [Known limits](known-limits.md) lists the cases it cannot prove
yet.

## v0.1.1 corrections

OpenShift results state the cluster limit. The updated Molecule examples
check ownership before writes and cleanup. Old copies can delete existing
configuration. Follow the [upgrade instructions](getting-started.md).

## v0.2.0: broaden supported changes and checks

- Add network platform support, including IOS-XR and NX-OS.
- Add configurable routing and interface health policies, including all-neighbor
  and minimum-neighbor-count checks and administrative and operational interface
  state checks. Define scope, exclusions, empty results, and failure behavior.
- Add configuration-line intake for changes that resource modules do not express.
  Select and validate the supported commands before making coverage claims.

Explicit health policies will remain distinguishable from expectations derived
from configuration tasks. No release date is set.
