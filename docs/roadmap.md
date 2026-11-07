# Roadmap

## v0.1.0: complete the current verification scope

Complete and review the implementation for the supported network services and
OpenShift route advertisement. Finish the declaration framework, migrate the
service implementations, and verify evidence handling and execution boundaries.
Keep automated checks and live validation status separate.

See [current coverage](coverage.md) for implemented behavior and validation gaps.
No release date is committed.

## v0.2.0: broaden supported changes and checks

- Add network platform support, including IOS-XR and NX-OS.
- Add configurable routing and interface health policies, including all-neighbor
  and minimum-neighbor-count checks and administrative and operational interface
  state checks. Define scope, exclusions, empty results, and failure behavior.
- Add configuration-line intake for changes that resource modules do not express.
  Select and validate the supported commands before making coverage claims.

Explicit health policies will remain distinguishable from expectations derived
from configuration tasks. These additions do not expand the v0.1.0 requirements.
