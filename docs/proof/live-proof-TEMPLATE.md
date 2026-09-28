# Task 17 live proof transcript

Unfilled template. This file contains no proof results.
Copy it to a dated file and fill it only from actual execution records.

## Run identity

- Date and start/end time in UTC: <fill>
- Operator: <fill>
- Source branch and commit: <fill>
- Working tree changes affecting the run: <fill>
- Controller and Python version: <fill>
- Controller ansible-core version and version output file: <fill>
- Installed converg.verify version and collection path: <fill>
- Built collection archive, SHA-256, and durable location: <fill>
- cisco.ios / arista.eos versions: <fill>
- ansible.netcommon / ansible.utils versions: <fill>
- Python SSH backend and version: <fill>
- ios-01 actual device version and version output file: <fill>
- eos-01 actual device version and version output file: <fill>
- Authoritative lab topology/config files reviewed and export locations: <fill>
- Differences from the reconstructed fixture: <fill>
- Tunnel command and confirmed endpoints: <fill>
- EOS data interface and baseline inbound ACL: <fill>
- Baseline routing and IPv4 unicast activation checks: <fill>
- Baseline neighbor absence and reset commands, if needed: <fill>
- Bystanders present (hold marker text and before/after bystander reads, or none): <fill>
- SSH shell preflight command, exit status, and output file: <fill>
- Durable evidence and complete transcript location: <fill>
- Unresolved limitations or deviations: <fill>

## Scenario 1: clean neighbor addition

- Attempt ID and UTC times: <fill>
- Exact expanded command and relevant environment: <fill>
- Pre-change evidence showing both neighbors absent: <fill>
- Vendor task outcomes showing both neighbors added: <fill>
- Complete transcript file and SHA-256: <fill>
- Ansible exit status: <fill>
- Exact converg status line: <fill>
- Actual failure codes: <fill>
- Public verdict run ID and verdict file: <fill>
- Evidence filename and durable path: <fill>
- Evidence SHA-256 and comparison with public body_sha256: <fill>
- Devices, peers, AS values, observed states, and sampling findings: <fill>
- Unexpected behavior or failed attempts: <fill>
- Verdict (scenario proved / failed proof / not run), with reason: <fill>

## Scenario 2: out of band filter

- Attempt ID and UTC times: <fill>
- Exact filter creation, attachment, and session-clear commands: <fill>
- Device, interface, ACL definition, and prior interface config: <fill>
- Filter command output files and exit statuses: <fill>
- Evidence of blocked reconnection, working reads, and working data link: <fill>
- cEOS firewall behavior and any workaround or deviation: <fill>
- Exact expanded proof command and relevant environment: <fill>
- Vendor task outcomes: <fill>
- Complete transcript file and SHA-256: <fill>
- Ansible exit status: <fill>
- Exact converg status line: <fill>
- Actual failure codes: <fill>
- Public verdict run ID and verdict file: <fill>
- Evidence filename and durable path: <fill>
- Evidence SHA-256 and comparison with public body_sha256: <fill>
- Timeout findings, successful reads, and observed peer states: <fill>
- Evidence distinguishing the injected fault from lab breakage: <fill>
- Unexpected behavior or failed attempts: <fill>
- Verdict (scenario proved / failed proof / not run), with reason: <fill>

## Scenario 3: filter removal and recovery

- Attempt ID and UTC times: <fill>
- Exact filter removal and session-clear commands: <fill>
- Cleanup output files, exit statuses, and confirmed restored interface state: <fill>
- Any other recovery changes: <fill>
- Exact expanded proof command and relevant environment: <fill>
- Complete transcript file and SHA-256: <fill>
- Ansible exit status: <fill>
- Exact converg status line: <fill>
- Actual failure codes: <fill>
- Public verdict run ID and verdict file: <fill>
- Evidence filename and durable path: <fill>
- Evidence SHA-256 and comparison with public body_sha256: <fill>
- Both device session states and sampling findings: <fill>
- Unexpected behavior or failed attempts: <fill>
- Verdict (scenario proved / failed proof / not run), with reason: <fill>

## Scenario 4: unsupported shell task

- Attempt ID and UTC times: <fill>
- Exact expanded command and relevant environment: <fill>
- Shell task source, captured action, and effective inventory host: <fill>
- Proof that the shell SSH read reached EOS and succeeded: <fill>
- Complete transcript file and SHA-256: <fill>
- Ansible exit status: <fill>
- Exact converg status line: <fill>
- Actual failure codes: <fill>
- Problem detail identifying the unsupported task: <fill>
- Public verdict run ID and verdict file: <fill>
- Evidence filename and durable path: <fill>
- Evidence SHA-256 and comparison with public body_sha256: <fill>
- Both device session states and sampling findings: <fill>
- Unexpected behavior or failed attempts: <fill>
- Verdict (scenario proved / failed proof / not run), with reason: <fill>

## Scenario 5: ignored vendor failure

- Attempt ID and UTC times: <fill>
- Exact expanded command and relevant environment: <fill>
- Vendor task source and actual rejection message: <fill>
- Proof that ignore_errors allowed execution to reach the final role: <fill>
- Complete transcript file and SHA-256: <fill>
- Ansible exit status: <fill>
- Exact converg status line: <fill>
- Actual failure codes: <fill>
- Problem detail identifying the failed task and ignored failure: <fill>
- Public verdict run ID and verdict file: <fill>
- Evidence filename and durable path: <fill>
- Evidence SHA-256 and comparison with public body_sha256: <fill>
- Post-run AS, neighbor state, and confirmation of no unintended AS change: <fill>
- Unexpected behavior or failed attempts: <fill>
- Verdict (scenario proved / failed proof / not run), with reason: <fill>

## Final gate assessment

- All five scenarios proved, with reason and unresolved failures: <fill>
- Cleanup command records and remaining device state: <fill>
- Raw evidence and transcript review limitations: <fill>
- Filled transcript and safe evidence commit: <fill>
- Reviewer and review date: <fill>
- Phase 4 gate verdict (proved / failed / incomplete), with reason: <fill>
