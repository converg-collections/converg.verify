# Live proof runbook

Run from the repository root on the controller. Set `LAB_HOST` to the SSH name
of the lab host. Use `.venv-dev` with ansible-core 2.20.8. Do not run Ansible on
the lab host, which has 2.16.16. Do not change `meta/runtime.yml` to bypass its version gate.

These are operator instructions, not a transcript. No live result is supplied.
Read [README.md](README.md) for the lab layout.
Stop at any failed prerequisite. A nonzero command exit alone is not a converg
FAIL. Each scenario needs a completed verdict, fresh evidence, and the intended
cause. Do not use check mode, host limits, tag filters, or audit mode.

## 0. Bystander hold

Read the marker on the lab host before anything else:

```bash
ssh "$LAB_HOST" 'cat ~/converg-lab/NOT-AT-REST.txt 2>/dev/null || echo "no marker: lab at rest"'
```

If there is no marker, the lab is at rest and this section does not apply. If the
marker declares a hold, the lab carries extra BGP sessions that are not part of
any scenario. They are bystanders: sessions between loopbacks, reached by static
routes over the fixture link. A live proof may run during the hold only by
following every rule in this section and the hold notes in steps 3 to 10.

During the 2026-09-27 hold the bystanders are:

| Device | Peer | Held state | Purpose |
| --- | --- | --- | --- |
| ios-01 | 10.100.255.2 (Loopback0) | Established, Up/Down numeric | 8-day age clock |
| ios-01 | 10.100.254.2 (Loopback1) | `Idle` | Idle age clock |
| ios-01 | 10.100.253.2 (Loopback2) | `Idle (Admin)` | admin-shut age clock |
| eos-01 | 10.100.255.1 (Loopback0) | `Established` | 8-day age clock |
| eos-01 | 10.100.253.1 (Loopback2) | not Established, `peerStateIdleReason: Admin` | admin shut |

eos-01 has no neighbor 10.100.254.1 on purpose. That is what holds the ios-01 side
Idle. The OSPF segment (ios-01 Gi5, eos-01 Ethernet4, eos-02 Ethernet1) and the
area 1 loopbacks (Loopback9) are also held. eos-02 runs no BGP.

Never do any of these while a hold is declared. Each one ends the hold:

- Redeploy or reboot any lab node, or reboot the lab host.
- `write memory` or `copy running-config startup-config` on any device.
- `clear ip bgp *` on ios-01, or a bare `clear ip bgp` on eos-01. A bare
  `clear ip bgp` is a complete command on EOS that resets every peer.
- Shut ios-01 GigabitEthernet2 or eos-01 Ethernet1. The static routes to the
  loopbacks use the fixture link.
- Add, remove, shut or clear any 10.100.25x.x neighbor, static route or loopback.
- Change the BGP router id or the BGP process on either router.
- Any OSPF clear or OSPF change on any router.
- A filter broader than the two fixture data addresses 10.100.0.1 and 10.100.0.2.
  A deny on all TCP 179 drops every bystander.

No proof may start within 10 minutes of a dense capture window, and none may
still be running when one opens. The windows are listed in
`~/converg-lab-cert/schedule-table.txt` on the lab host. This keeps the ios-01
vty lines free (it has five) and keeps the window reads clean.

What converg reports about the bystanders. The scenario playbooks name only the
fixture peers 10.100.0.2 and 10.100.0.1, so the bystanders create no intent
obligation: scenario 1 still reports 6 obligations on 2 devices. (The 2026-09-18
proof counted 8: IPv4 unicast activation was its own obligation then. The
`bgp.neighbor.configured` row now reads the per-family summary, which lists only
activated peers, so a configured neighbor that is not activated still fails.) converg treats
every other peer in the read cell as a preservation subject and reports each
bystander as a preservation finding. Only a REFUTED finding blocks the gate.
UNKNOWN and PRESERVED do not. Expected findings, as read from the tree on
2026-09-27:

- ios-01 10.100.255.2: PRESERVED with `healthy_at_start` PROVEN while its age
  renders as `hh:mm:ss` or `NdHHh` (up to 6 days), then UNKNOWN
  `no_certified_age_witness` from `1w0d` until the `NwNd` rendering is certified.
- ios-01 10.100.254.2 and 10.100.253.2: UNKNOWN, because non-Established ages are
  not certified yet. Once they are certified: PRESERVED with `healthy_at_start`
  REFUTED (the peer was already down before the change).
- every eos-01 bystander: UNKNOWN `uncertified_clock_basis` until the EOS clock
  basis is certified.

These expectations follow the code, not the lab. Before each proof run, re-read
`preservation.py` and the IOS and EOS BGP bindings on the tree you are proving,
and adjust the expected findings to that tree. Never adjust the lab to match an
expectation.

A bystander that changes state during a run is REFUTED or REESTABLISHED, and a
REFUTED finding fails the gate. That is converg working, but the attempt is not
proof of the scenario. Stop and report it.

Record the marker text and the bystander reads with each proof.

## 1. Open the tunnel

After any lab redeploy, clear both stale device keys on this controller. The
third node, eos-02 on 127.0.0.1:46013, takes no part in these scenarios, so the
proof tunnel does not forward its port.

```bash
ssh-keygen -R "[127.0.0.1]:46011"
ssh-keygen -R "[127.0.0.1]:46012"
```

Expect removal of old entries or a report that none exist. Stop for other
errors. Host key checking is disabled for these disposable lab endpoints.

In a separate terminal on this controller, run:

```bash
ssh -N -o ExitOnForwardFailure=yes \
  -L 127.0.0.1:46011:127.0.0.1:46011 \
  -L 127.0.0.1:46012:127.0.0.1:46012 "$LAB_HOST"
```

Expect the command to stay open without a prompt after login. Keep it running.
A bind error or closed SSH connection is a failed prerequisite. Do not connect
to an unrelated process already listening on either local port.

## 2. Prepare the controller and collection

Use Bash. The following steps use no downloads. Vendor collections and their
Python SSH dependencies must already be installed. Provision missing packages
through the operator's normal source before starting a proof.

```bash
cd "$(git rev-parse --show-toplevel)"
umask 077
set -o pipefail
set -u
export PROOF_ROOT
PROOF_ROOT=$(mktemp -d /tmp/converg-live-proof.XXXXXXXX)
mkdir "$PROOF_ROOT/build" "$PROOF_ROOT/collections" "$PROOF_ROOT/records"
export ANSIBLE_CONFIG="$PROOF_ROOT/ansible.cfg"
cat > "$ANSIBLE_CONFIG" <<'CFG'
[defaults]
host_key_checking = False
stdout_callback = default
retry_files_enabled = False
collections_scan_sys_path = False
CFG
export ANSIBLE_COLLECTIONS_PATH="$PROOF_ROOT/collections:$HOME/.ansible/collections:/usr/share/ansible/collections"
export ANSIBLE_HOST_KEY_CHECKING=False
export ANSIBLE_NOCOLOR=1
# Do not set an empty value: ansible-core 2.20.8 stops with
# "A non-empty plugin name is required" (exit 250).
unset ANSIBLE_CALLBACKS_ENABLED
.venv-dev/bin/ansible --version | tee "$PROOF_ROOT/records/ansible-version.txt"
.venv-dev/bin/ansible-galaxy collection list | tee "$PROOF_ROOT/records/collections-before.txt"
command -v ssh
command -v sshpass
.venv-dev/bin/python - <<'PYSSH'
import importlib.util
available = [name for name in ("paramiko", "pylibsshext")
             if importlib.util.find_spec(name) is not None]
if not available:
    raise SystemExit("Missing network_cli SSH backend in .venv-dev. Stop here.")
print("Available SSH backends:", ", ".join(available))
PYSSH
.venv-dev/bin/ansible-galaxy collection build --output-path "$PROOF_ROOT/build"
.venv-dev/bin/ansible-galaxy collection install \
  "$PROOF_ROOT/build/converg-verify-0.1.0.tar.gz" \
  -p "$PROOF_ROOT/collections" --no-deps --offline
.venv-dev/bin/ansible-galaxy collection list | tee "$PROOF_ROOT/records/collections-after.txt"
sha256sum "$PROOF_ROOT/build/converg-verify-0.1.0.tar.gz" | tee "$PROOF_ROOT/records/collection-sha256.txt"
git rev-parse HEAD | tee "$PROOF_ROOT/records/source-commit.txt"
git status --short | tee "$PROOF_ROOT/records/source-status.txt"
cp "$ANSIBLE_CONFIG" "$PROOF_ROOT/records/ansible.cfg"
printf 'ANSIBLE_CONFIG=%s\nANSIBLE_COLLECTIONS_PATH=%s\n' \
  "$ANSIBLE_CONFIG" "$ANSIBLE_COLLECTIONS_PATH" \
  | tee "$PROOF_ROOT/records/controller-environment.txt"
printf '%s\n' "$PROOF_ROOT"
```

Expect core 2.20.8, converg.verify 0.1.0 in the temporary collection path,
cisco.ios 11.4.2, and arista.eos 12.2.0. Record ansible.netcommon and ansible.utils
versions too. The 2026-09-18 proof used 8.5.3 and 6.0.3 respectively. If these
differ, record the difference and resolve compatibility before accepting proof.
`sshpass` is required only for scenario 4. `.venv-dev` needs a supported
network_cli SSH backend, `paramiko` or `pylibsshext`, before live runs.
A missing command, missing collection, version warning, build failure, or
install failure blocks the proof. Stop before running scenarios.

This runbook names the current 0.1.0 archive. If `galaxy.yml` changes, update
that path and record the actual version. Do not silently use an old archive.
The temporary path takes precedence over any other converg installation.
Keep `PROOF_ROOT` until the transcript and its evidence are preserved.

Check playbook syntax without contacting devices:

```bash
for playbook in change-bgp scenario-1-pass scenario-4-unsupported scenario-5-ignored-failure; do
  .venv-dev/bin/ansible-playbook -i lab/inventory.yml "lab/$playbook.yml" --syntax-check || break
done
```

Expect all four syntax checks to succeed. This does not establish live behavior.
Stop if any check fails.

## 3. Inspect the real baseline

All ad hoc Ansible commands below run outside the measured playbook with the
capture callback disabled. They are out of band for this proof. Do not insert
these reads, filters, clears, or resets into the captured change playbook.

```bash
.venv-dev/bin/ansible ios-01 -i lab/inventory.yml -m cisco.ios.ios_command \
  -a '{"commands":["show version","show privilege","show ip interface brief","show running-config | section ^router bgp","show bgp ipv4 unicast summary"]}' \
  2>&1 | tee "$PROOF_ROOT/records/ios-baseline.txt"
.venv-dev/bin/ansible eos-01 -i lab/inventory.yml -m arista.eos.eos_command \
  -a '{"commands":["show version","show ip interface brief","show running-config section router bgp","show ip bgp summary vrf default | json","show running-config section ^interface","show ip access-lists"]}' \
  2>&1 | tee "$PROOF_ROOT/records/eos-baseline.txt"
```

cEOS 4.32.0F answers `% Incomplete command` to `show running-config interfaces`,
so the EOS read uses `show running-config section ^interface`.

Expect both reads to succeed. Confirm IOS-XE 17.06.05 and EOS 4.32.0F, the two
local AS values, and the addresses in the inventory record. IOS must be
privilege 15. EOS must enter enable without a password. Inspect the actual
interface names, addresses, link state, and IPv4 unicast settings. Compare the
authoritative files under `~/converg-lab/` on the lab host with the copies in
`lab/`. Preserve actual exports if available.

An SSH failure, parser error, missing interface address, disabled routing,
wrong AS, or unexpected platform is a failed prerequisite. Resolve it outside
the proof and record what changed. The playbook does not configure baseline
interfaces or address-family policy. A configured but inactive address family
can prevent the first PASS.

During a bystander hold (step 0), the two BGP summaries also show the bystander
rows. Expect on ios-01: 10.100.255.2 with a numeric State/PfxRcd, 10.100.254.2
`Idle` or `Active`, 10.100.253.2 `Idle (Admin)`. Expect on eos-01: 10.100.255.1
`Established`, and 10.100.253.1 not Established with `peerStateIdleReason`
`Admin`. Record them. Stop if any bystander is missing or in another state.

During a hold, also prove out of band that the vendor modules parse the
bystander configuration (multihop, update-source, shutdown) before a merged run
depends on them. These reads change nothing:

```bash
.venv-dev/bin/ansible ios-01 -i lab/inventory.yml -m cisco.ios.ios_bgp_global \
  -a '{"state":"gathered"}' \
  2>&1 | tee "$PROOF_ROOT/records/ios-bgp-gathered.txt"
.venv-dev/bin/ansible eos-01 -i lab/inventory.yml -m arista.eos.eos_bgp_global \
  -a '{"state":"gathered"}' \
  2>&1 | tee "$PROOF_ROOT/records/eos-bgp-gathered.txt"
```

Expect both to succeed and to list the bystander neighbors. A parse failure
blocks the proof: a merged run would fail in the same module.

The scenario 2 filter goes on ios-01 GigabitEthernet2, the IOS-XE side of the
fixture link (cEOS rejects interface ACLs; see step 6). Check that interface:

```bash
.venv-dev/bin/ansible ios-01 -i lab/inventory.yml -m cisco.ios.ios_command \
  -a '{"commands":["show running-config interface GigabitEthernet2","show ip access-lists"]}' \
  2>&1 | tee "$PROOF_ROOT/records/ios-peer-interface-before.txt"
```

Expect a routed interface with 10.100.0.1/30. It must have no existing inbound
IPv4 ACL. Confirm that `CONVERG_PROOF_BGP` is not already defined or attached
anywhere. If either condition fails, stop. Do not replace an existing ACL. Have
the operator prepare a separate, reviewed filter and restore procedure that
preserves it. Record that deviation before continuing.

Check the exact SSH exec mechanism used by scenario 4:

```bash
SSHPASS=admin sshpass -e ssh -T \
  -o StrictHostKeyChecking=no -o ConnectTimeout=15 \
  -o NumberOfPasswordPrompts=1 \
  -o PreferredAuthentications=password,keyboard-interactive \
  -o PubkeyAuthentication=no -p 46012 admin@127.0.0.1 'show version' \
  2>&1 | tee "$PROOF_ROOT/records/eos-shell-preflight.txt"
```

Expect exit zero and real EOS version output. If EOS rejects SSH exec or the
command fails, scenario 4 cannot prove that the unsupported task is named as written.
Stop and resolve that limitation. Do not mask the failure with `failed_when`.

## 4. Set up transcript capture

Paste this Bash function in the same terminal. It gives each attempt its own
directory, records the expanded command, preserves Ansible's exit status, and
prints the actual public verdict. It compares the public digest with the
complete evidence file bytes. It never supplies an expected result.

```bash
run_scenario() {
  local attempt="$1" playbook="$2" run_dir
  local -a pipeline_status
  run_dir="$PROOF_ROOT/records/$attempt"
  mkdir "$run_dir" || return 1
  mkdir "$run_dir/capture" "$run_dir/evidence" || return 1
  {
    printf 'ANSIBLE_CALLBACKS_ENABLED=%q CONVERG_CAPTURE_DIR=%q ' \
      converg.verify.capture "$run_dir/capture"
    printf '%q ' .venv-dev/bin/ansible-playbook -v -i lab/inventory.yml "$playbook" \
      -e converg_mode=enforce -e "converg_artifact_dir=$run_dir/evidence"
    printf '\n'
  } | tee "$run_dir/command.txt"
  ANSIBLE_CALLBACKS_ENABLED=converg.verify.capture \
  CONVERG_CAPTURE_DIR="$run_dir/capture" \
    .venv-dev/bin/ansible-playbook -v -i lab/inventory.yml "$playbook" \
      -e converg_mode=enforce -e "converg_artifact_dir=$run_dir/evidence" \
      2>&1 | tee "$run_dir/transcript.txt"
  pipeline_status=("${PIPESTATUS[@]}")
  printf '%s\n' "${pipeline_status[0]}" | tee "$run_dir/exit-status.txt"
  if (( pipeline_status[1] != 0 )); then
    printf '%s\n' 'Transcript capture failed. This attempt is not proof.'
    return 1
  fi
  .venv-dev/bin/python - "$run_dir" <<'PY' | tee "$run_dir/result.txt"
import hashlib
import json
import sys
from pathlib import Path

root = Path(sys.argv[1])
verdicts = list((root / "capture").glob("*/verdict.json"))
artifacts = list((root / "evidence").glob("converg-*.json"))
if len(verdicts) != 1 or len(artifacts) != 1:
    raise SystemExit("FAILED PROOF: need exactly one verdict and one evidence file")
public = json.loads(verdicts[0].read_text())
path = artifacts[0]
raw = path.read_bytes()
evidence = json.loads(raw)
digest = hashlib.sha256(raw).hexdigest()
if public["artifact"] != {"filename": path.name, "body_sha256": digest}:
    raise SystemExit("FAILED PROOF: evidence filename or digest does not match")
if public["run_id"] != evidence["run_id"] or any(
    public[key] != evidence["result"][key]
    for key in ("status", "summary", "failure_codes")
):
    raise SystemExit("FAILED PROOF: public verdict and evidence disagree")
print(json.dumps(public, indent=2))
print("Evidence:", path)
print("SHA-256:", digest)
print("Problems:", json.dumps(evidence["problems"]))
print("Findings:", json.dumps(evidence["findings"]))
PY
}
```

During a bystander hold, also paste this function. It reads both BGP summaries
out of band, with the capture callback disabled, into the attempt's directory:

```bash
bystander_read() {
  local attempt="$1" when="$2"
  mkdir -p "$PROOF_ROOT/records/bystanders"
  .venv-dev/bin/ansible ios-01 -i lab/inventory.yml -m cisco.ios.ios_command \
    -a '{"commands":["show clock","show bgp ipv4 unicast summary"]}' \
    2>&1 | tee "$PROOF_ROOT/records/bystanders/$attempt-$when-ios.txt"
  .venv-dev/bin/ansible eos-01 -i lab/inventory.yml -m arista.eos.eos_command \
    -a '{"commands":["show clock","show ip bgp summary vrf default | json"]}' \
    2>&1 | tee "$PROOF_ROOT/records/bystanders/$attempt-$when-eos.txt"
}
```

Run `bystander_read <attempt> before` just before each `run_scenario` and
`bystander_read <attempt> after` just after it. After the run, the ios-01
10.100.255.2 Up/Down must equal its value before plus the elapsed time, at the
grain it renders (seconds for `hh:mm:ss`, hours for `NdHHh`, days for `NwNd`).
The eos-01 10.100.255.1 `upDownTime` must not have moved by more than a second.
The Idle and Idle (Admin) rows must keep their state words. Anything else means
the attempt disturbed the hold: stop and report before any further run.

During a hold, every scenario below keeps the status and failure codes it
expects without a hold. The evidence also lists each bystander as a preservation
finding with the outcomes given in step 0. A bystander REFUTED or REESTABLISHED
means a bystander moved during the run. That attempt is not proof of the
scenario, even if its status matches: stop and report.

Do not enable Bash `errexit` for these runs. Expected negative scenarios return
nonzero from Ansible. The function records that code; its own final exit code
only describes evidence extraction. Inspect `exit-status.txt`, `result.txt`,
and the complete transcript for every attempt. Use a new attempt name on any
rerun, for example `2-retry-1`. Never overwrite a failed attempt.

## 5. Scenario 1: the automation adds the neighbors

Start without the fixture-link neighbors 10.100.0.2 (on ios-01) and 10.100.0.1
(on eos-01). Never remove a 10.100.25x.x neighbor. Inspect the baseline reads
first. If a target neighbor already exists, remove only that peer outside
capture. Run each of these commands only for a peer that is present:

```bash
.venv-dev/bin/ansible ios-01 -i lab/inventory.yml -m cisco.ios.ios_config \
  -a '{"parents":["router bgp 65001"],"lines":["no neighbor 10.100.0.2"]}' \
  2>&1 | tee "$PROOF_ROOT/records/ios-reset.txt"
.venv-dev/bin/ansible eos-01 -i lab/inventory.yml -m arista.eos.eos_config \
  -a '{"parents":["router bgp 65002"],"lines":["no neighbor 10.100.0.1"]}' \
  2>&1 | tee "$PROOF_ROOT/records/eos-reset.txt"
```

Expect only the named peer to be removed. Do not remove a whole BGP process.
Read both BGP sections again and preserve the pre-change state:

```bash
.venv-dev/bin/ansible ios-01 -i lab/inventory.yml -m cisco.ios.ios_command \
  -a '{"commands":["show running-config | section ^router bgp"]}' \
  2>&1 | tee "$PROOF_ROOT/records/ios-before-change.txt"
.venv-dev/bin/ansible eos-01 -i lab/inventory.yml -m arista.eos.eos_command \
  -a '{"commands":["show running-config section router bgp"]}' \
  2>&1 | tee "$PROOF_ROOT/records/eos-before-change.txt"
run_scenario 1 lab/scenario-1-pass.yml
```

Expect both vendor tasks to add their neighbor, then `converg PASS` and Ansible
exit zero. The evidence must include both devices with the expected AS values,
both peers Established, and no failure codes. Session observations require three
healthy samples. Policy is fixed at a 5 second initial wait, 5 second interval,
120 seconds per device, and 30 seconds per read. The inventory's 90 second
command timeout does not weaken the sealed sampling policy.

Failed proof: neighbors were already present, no real addition occurred, either
device is absent from evidence, the role did not run, a version gate failed,
there is no digest-matched artifact, or PASS is missing. A recap alone proves
nothing. Resolve the cause before scenario 2.

## 6. Scenario 2: block BGP outside capture

Note, 2026-10-15: `arista.eos.eos_config` and `cisco.ios.ios_config` worked
under ansible.netcommon 8.7.1 on that date, in the prepare and cleanup steps of
a Molecule run on this lab. Deviation 3 of the 2026-09-18 proof
(`arista.eos.eos_config` broken) no longer holds. The direct SSH session below
stays the documented path for the filter until a run that applies it with
`cisco.ios.ios_config` is measured.

The filter goes on ios-01 GigabitEthernet2, the interface checked in step 3.
cEOS rejects interface ACLs with `% Unavailable command (not supported on this
hardware platform)`, so the 2026-09-18 proof applied this filter on the IOS-XE
side, and this step does the same. The ACL drops TCP 179 in both source-port and
destination-port forms from 10.100.0.2 to 10.100.0.1 and permits all other IP
traffic. It names only the two fixture data addresses, so the loopback
bystanders of a hold keep their sessions. Never widen it: a deny on any TCP 179
drops every bystander. SSH uses the management path. These changes affect
running config only; do not save them to startup config.

Apply the lines over a direct SSH session, as on 2026-09-18. Ansible's config
modules were not reliable for this out of band change on that date
(`ansible.netcommon.cli_config` reported no change while skipping an interface
stanza). Record the session:

```bash
script -q -c 'ssh -o StrictHostKeyChecking=no -p 46011 admin@127.0.0.1' \
  "$PROOF_ROOT/records/filter-create.txt"
```

Log in with `admin`/`admin` and enter exactly these lines, then `exit`:

```text
configure terminal
ip access-list extended CONVERG_PROOF_BGP
 10 deny tcp host 10.100.0.2 host 10.100.0.1 eq bgp
 20 deny tcp host 10.100.0.2 eq bgp host 10.100.0.1
 30 permit ip any any
exit
interface GigabitEthernet2
 ip access-group CONVERG_PROOF_BGP in
end
clear ip bgp 10.100.0.2
```

Every `clear ip bgp` in this runbook names a fixture peer. Never run
`clear ip bgp *` on ios-01 or a bare `clear ip bgp` on eos-01.

Expect ACL creation and attachment to succeed, followed by a reset of that one
peer. If any line is rejected, stop and use the removal lines in scenario 3 for
any partial setup. Do not count command rejection as a converg result.

Check actual enforcement before the measured run:

```bash
.venv-dev/bin/ansible ios-01 -i lab/inventory.yml -m cisco.ios.ios_command \
  -a '{"commands":["show running-config interface GigabitEthernet2","show ip access-lists CONVERG_PROOF_BGP","show bgp ipv4 unicast summary","ping 10.100.0.2 repeat 3"]}' \
  2>&1 | tee "$PROOF_ROOT/records/filter-check-ios.txt"
.venv-dev/bin/ansible eos-01 -i lab/inventory.yml -m arista.eos.eos_command \
  -a '{"commands":["show ip bgp summary vrf default | json","ping 10.100.0.1 repeat 3"]}' \
  2>&1 | tee "$PROOF_ROOT/records/filter-check-eos.txt"
```

Expect working SSH, valid BGP summaries, configured peers with the same AS
values, and a fixture session that cannot reestablish. Ping should still work.
During a hold, the bystander rows must be unchanged. Check these outputs again
after at least one reconnect attempt. Preserve the second reads under new
filenames. The ACL match counters in `show ip access-lists CONVERG_PROOF_BGP` help
confirm packet drops. Do not use a single transient reset state as proof that
the ACL works.

If BGP comes back while the ACL is attached, the filter is ineffective. If SSH,
summary reads, ping, or the data link fail, the lab may be broken. Either
outcome blocks scenario 2. Remove the test ACL, resolve the cause, document it,
and restart at scenario 1. Do not alter host-wide firewall policy during proof,
and do not substitute a neighbor shutdown for a traffic filter.

Once the filter is confirmed, run:

```bash
run_scenario 2 lab/scenario-1-pass.yml
```

Expect the BGP configuration tasks to succeed, then `converg FAIL` naming
`CONVERGENCE_TIMEOUT`, and Ansible exit nonzero at enforcement. The evidence
must show both configured peers with correct AS values, successful reads, and
non-Established session observations. Allow several minutes for sequential
device sampling. Keep the filter attached throughout the run.

Failed proof: PASS, no completed verdict, an unreachable device, a read/parser
failure, a failed configuration task, or failure codes caused by anything other
than the blocked session. Require `CONVERGENCE_TIMEOUT` without integrity,
capture, automation, observation, or state-mismatch failures. A broken tunnel
is not the negative scenario. Preserve failed attempts, then remove the filter.

## 7. Scenario 3: remove the filter and recover

Remove the attachment before deleting the ACL. This also cleans up a partial
scenario 2. The preflight required no previous inbound ACL, so there is no old
attachment to restore. Use a recorded direct SSH session again:

```bash
script -q -c 'ssh -o StrictHostKeyChecking=no -p 46011 admin@127.0.0.1' \
  "$PROOF_ROOT/records/filter-remove.txt"
```

Enter exactly these lines, then `exit`:

```text
configure terminal
interface GigabitEthernet2
 no ip access-group CONVERG_PROOF_BGP in
exit
no ip access-list extended CONVERG_PROOF_BGP
end
clear ip bgp 10.100.0.2
```

Then read back and run the proof:

```bash
.venv-dev/bin/ansible ios-01 -i lab/inventory.yml -m cisco.ios.ios_command \
  -a '{"commands":["show running-config interface GigabitEthernet2","show ip access-lists","show bgp ipv4 unicast summary"]}' \
  2>&1 | tee "$PROOF_ROOT/records/filter-removed.txt"
run_scenario 3 lab/scenario-1-pass.yml
```

Expect the ACL and attachment to be absent. The clear starts a fresh connection
attempt. Expect `converg PASS`, exit zero, no failure codes, and both devices
Established in fresh evidence. Stop if cleanup fails before running the proof.

Failed proof: the filter remains, either device cannot be read, a fresh PASS is
missing, or the run used earlier evidence. Repeated manual configuration repairs
are not evidence of recovery from removing only this filter. Record any repair
and repeat the sequence from scenario 1.

## 8. Scenario 4: name an unsupported task

This scenario can run alone after setup on a healthy lab. No test ACL may remain.
It applies the valid neighbors, then runs `ansible.builtin.shell` for inventory
host `eos-01`. That task uses a controller shell to issue SSH `show version` to
the real EOS device. It is not delegated to localhost. All vendor tasks and
converg reads still use `network_cli`.

```bash
run_scenario 4 lab/scenario-4-unsupported.yml
```

Expect the shell task itself to succeed and the two sessions to be healthy.
Expect `converg PASS`, no failure codes, and Ansible exit zero. The PASS is
scoped: the summary must count `1 unclaimed task` on `1 device` and name the
shell task with its reason, for example
`unclaimed: task 6 ansible.builtin.shell on eos-01 (no_adapter_for_action)`.
The task number is the shell task's place in the captured run. The line never
carries the task name. Depending on Ansible action resolution, the captured
action name can be `ansible.builtin.command`, which implements the shell action.
Check the shell playbook source and `scope.unclaimed` in the evidence file as
well as the line.

Failed proof: the shell was skipped, was attributed to localhost, never read
EOS, or failed because of missing sshpass, SSH exec rejection, authentication,
or a connection error. `ignore_errors` lets the verifier report such failures;
it does not make them valid unsupported-task proof. A failed shell is classified
as `AUTOMATION_FAILED` before unsupported-action checking. Require a PASS with
every obligation met, healthy device findings, and the shell task named as
unclaimed with reason `no_adapter_for_action`.

## 9. Scenario 5: reject an ignored vendor failure

This scenario can also run alone after setup on a healthy lab. It first merges
the valid neighbors. It then asks arista.eos.eos_bgp_global to merge AS 65003
while the real EOS process uses AS 65002. The module reads running state and
rejects a second BGP instance before sending configuration commands.

```bash
run_scenario 5 lab/scenario-5-ignored-failure.yml
```

Expect the named vendor task to fail with `Only one bgp instance is allowed per
device`, then show that Ansible ignored the error and continued to the final
role. Expect `converg FAIL`, code `AUTOMATION_FAILED`, and nonzero Ansible exit
at enforcement. The problem detail must name the ignored task and `eos-01`.
The earlier valid tasks still provide obligations and real device observations.

Failed proof: the conflicting-AS task succeeded or was skipped, the failure
came from transport or missing dependencies, Ansible ended before the role,
or no digest-matched evidence exists. Require `AUTOMATION_FAILED` for that
actual ignored vendor failure and no unrelated failure codes. There is no
`failed_when` override and no invented module result.

Confirm the rejected request did not change the real local AS or peers:

```bash
.venv-dev/bin/ansible eos-01 -i lab/inventory.yml -m arista.eos.eos_command \
  -a '{"commands":["show running-config section router bgp","show ip bgp summary vrf default | json"]}' \
  2>&1 | tee "$PROOF_ROOT/records/eos-after-ignored-failure.txt"
```

Expect AS 65002, peer 10.100.0.1 in AS 65001, and Established. Unexpected config
changes invalidate this scenario. Preserve them and resolve the lab state.

## 10. Preserve the real proof

Check that the test ACL is gone and both devices remain reachable. Leave the
intended neighbor change in place. Do not persist temporary faults or delete
capture directories. If a run was interrupted, finish filter cleanup first.

During a bystander hold the end state is different: fixture-link neighbors
removed (10.100.0.2 on ios-01 and 10.100.0.1 on eos-01, with the step 5 reset
commands); bystanders unchanged and still in their held state; test ACL gone.
Take a final `bystander_read final after` and check it as in step 4. The
end-of-hold cleanup expects no fixture-link neighbor and no ACL.

Copy `docs/proof/live-proof-TEMPLATE.md` to a dated document only when filling it
with actual observations. Include all five expanded commands, complete status
lines, failure codes, evidence filenames, and SHA-256 values. Include the
preflight, filter, recovery, and rejected-AS records. Mark incomplete or failed
scenarios plainly. A correctly reported FAIL is a successful negative scenario
only when the intended cause is established.

Preserve `records/`, the built collection archive and its digest, and any real
lab exports in a durable location. Review raw device output and captures for
credentials before committing them. Do not edit digest-covered evidence bytes.
If a sensitive artifact cannot be committed, record its digest and controlled
storage location and mark that review limitation. The transcript must reference
artifacts a reviewer can retrieve; a path in `/tmp` alone is not enough.

After review, the operator can commit a filled transcript and its safe evidence
by explicit path. This is a separate live execution step. Example, after setting
`PROOF_DATE` to the actual run date and creating that file:

```bash
git add "docs/proof/live-proof-$PROOF_DATE.md"
git commit -m "docs: record the live two vendor proof"
```

Stage any evidence files by their explicit paths too. Do not stage the template
as a result. Do not use broad staging, merge, or push as part of this runbook.
A live proof is complete only when all five scenarios have reviewable live
evidence and the filled transcript is committed.
