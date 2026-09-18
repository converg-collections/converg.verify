# Task 17 live proof

Run from `/path/to/converg` on the controller.
Use `.venv-dev` with ansible-core 2.20.8. Do not run Ansible on lab-host, which has
2.16.16. Do not change `meta/runtime.yml` to bypass its version gate.

These are operator instructions, not a transcript. No live result is supplied.
Read [README.md](README.md) for the reconstructed and missing fixture details.
Stop at any failed prerequisite. A nonzero command exit alone is not a converg
FAIL. Each scenario needs a completed verdict, fresh evidence, and the intended
cause. Do not use check mode, host limits, tag filters, or audit mode.

## 1. Open the tunnel

After any lab redeploy, clear both stale device keys on this controller:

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
  -L 127.0.0.1:46012:127.0.0.1:46012 lab-host
```

Expect the command to stay open without a prompt after login. Keep it running.
A bind error or closed SSH connection is a failed prerequisite. Do not connect
to an unrelated process already listening on either local port.

## 2. Prepare the controller and collection

Use Bash. The following steps use no downloads. Vendor collections and their
Python SSH dependencies must already be installed. Provision missing packages
through the operator's normal source before starting a proof.

```bash
cd /path/to/converg
umask 077
set -o pipefail
set -u
export PROOF_ROOT
PROOF_ROOT=$(mktemp -d /tmp/converg-task17.XXXXXXXX)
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
export ANSIBLE_CALLBACKS_ENABLED=''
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
versions too. The builder found 8.5.3 and 6.0.3 respectively. If these differ,
record the difference and resolve compatibility before accepting proof.
`sshpass` is required only for scenario 4. It was absent on the builder's PATH.
Neither `paramiko` nor `pylibsshext` was importable in the builder's `.venv-dev`.
Install a supported network_cli SSH backend into that venv before live runs.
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
  -a '{"commands":["show version","show ip interface brief","show running-config section router bgp","show ip bgp summary vrf default | json","show running-config interfaces","show ip access-lists"]}' \
  2>&1 | tee "$PROOF_ROOT/records/eos-baseline.txt"
```

Expect both reads to succeed. Confirm IOS-XE 17.06.05 and EOS 4.32.0F, the two
local AS values, and the addresses in the inventory record. IOS must be
privilege 15. EOS must enter enable without a password. Inspect the actual
interface names, addresses, link state, and IPv4 unicast settings. Compare the
authoritative files under `~/converg-lab/` on lab-host with the
incomplete files in this repository. Preserve actual exports if available.

An SSH failure, parser error, missing interface address, disabled routing,
wrong AS, or unexpected platform is a failed prerequisite. Resolve it outside
the proof and record what changed. The playbook does not configure baseline
interfaces or address-family policy. A configured but inactive address family
can prevent the first PASS.

Select the EOS interface that carries 10.100.0.2/30 toward IOS. Its name was not
provided to the builder. Enter the actual name, not an example name:

```bash
read -r -p 'EOS interface carrying 10.100.0.2/30: ' EOS_PEER_IF
export EOS_PEER_IF
if [[ ! "$EOS_PEER_IF" =~ ^[A-Za-z][A-Za-z0-9/.:_-]*$ ]]; then
  printf '%s\n' 'Invalid interface name. Stop and inspect the device.'
  unset EOS_PEER_IF
else
  printf '%s\n' "$EOS_PEER_IF" | tee "$PROOF_ROOT/records/eos-peer-interface.txt"
fi
.venv-dev/bin/ansible eos-01 -i lab/inventory.yml -m arista.eos.eos_command \
  -a "{\"commands\":[\"show running-config interfaces $EOS_PEER_IF\"]}" \
  2>&1 | tee "$PROOF_ROOT/records/eos-peer-interface-before.txt"
```

Expect a routed data interface with the supplied address. It must have no
existing inbound IPv4 ACL. Confirm that `CONVERG_T17_BGP` is not already defined
or attached anywhere. If either condition fails, stop. Do not replace an
existing ACL. Have the operator prepare a separate, reviewed filter and restore
procedure that preserves it. Record that deviation before continuing.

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
command fails, scenario 4 cannot prove unsupported-task rejection as written.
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

Do not enable Bash `errexit` for these runs. Expected negative scenarios return
nonzero from Ansible. The function records that code; its own final exit code
only describes evidence extraction. Inspect `exit-status.txt`, `result.txt`,
and the complete transcript for every attempt. Use a new attempt name on any
rerun, for example `2-retry-1`. Never overwrite a failed attempt.

## 5. Scenario 1: the automation adds the neighbors

Start without either neighbor. Inspect the baseline reads first. If a target
neighbor already exists, remove only that peer outside capture. Run each of
these commands only for a peer that is present:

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

Use the EOS interface selected in step 3. These commands create a named,
reversible ingress ACL. It drops TCP 179 in both source-port and destination-port
forms between the two data addresses. Other IP traffic is permitted. SSH uses
the management path. These changes affect running config only; do not save them
to startup config.

```bash
.venv-dev/bin/ansible eos-01 -i lab/inventory.yml -m arista.eos.eos_config \
  -a '{"parents":["ip access-list CONVERG_T17_BGP"],"lines":["10 deny tcp host 10.100.0.1 host 10.100.0.2 eq 179","20 deny tcp host 10.100.0.1 eq 179 host 10.100.0.2","30 permit ip any any"]}' \
  2>&1 | tee "$PROOF_ROOT/records/filter-create.txt"
.venv-dev/bin/ansible eos-01 -i lab/inventory.yml -m arista.eos.eos_config \
  -a "{\"parents\":[\"interface $EOS_PEER_IF\"],\"lines\":[\"ip access-group CONVERG_T17_BGP in\"]}" \
  2>&1 | tee "$PROOF_ROOT/records/filter-attach.txt"
.venv-dev/bin/ansible eos-01 -i lab/inventory.yml -m arista.eos.eos_command \
  -a '{"commands":["clear ip bgp 10.100.0.1"]}' \
  2>&1 | tee "$PROOF_ROOT/records/filter-clear-peer.txt"
```

Expect ACL creation and attachment to succeed, followed by a peer reset. If any
command is rejected, stop and use the removal commands in scenario 3 for any
partial setup. Do not count command rejection as a converg result.

Check actual enforcement before the measured run:

```bash
.venv-dev/bin/ansible eos-01 -i lab/inventory.yml -m arista.eos.eos_command \
  -a "{\"commands\":[\"show running-config interfaces $EOS_PEER_IF\",\"show ip access-lists CONVERG_T17_BGP\",\"show ip bgp summary vrf default | json\",\"ping 10.100.0.1 repeat 3\"]}" \
  2>&1 | tee "$PROOF_ROOT/records/filter-check-eos.txt"
.venv-dev/bin/ansible ios-01 -i lab/inventory.yml -m cisco.ios.ios_command \
  -a '{"commands":["show bgp ipv4 unicast summary","ping 10.100.0.2 repeat 3"]}' \
  2>&1 | tee "$PROOF_ROOT/records/filter-check-ios.txt"
```

Expect working SSH, valid BGP summaries, configured peers with the same AS
values, and a session that cannot reestablish. Ping should still work. Check
these outputs again after at least one reconnect attempt. Preserve the second
reads under new filenames. ACL counters may help confirm packet drops if this
image exposes them. Do not use a single transient reset state as proof that
the ACL works.

The supplied lab notes report missing `ip_tables` and a post-deploy
`iptables -P INPUT ACCEPT` workaround. That can change how cEOS enforces traffic
to its own control plane. An accepted ACL command does not prove enforcement.
If BGP comes back while the ACL is attached, the filter is ineffective here.
If SSH, summary reads, ping, or the data link fail, the lab may be broken.
Either outcome blocks scenario 2. Remove the test ACL. Have the lab operator
resolve the firewall or choose a verified equivalent filter, then document it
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
attachment to restore.

```bash
.venv-dev/bin/ansible eos-01 -i lab/inventory.yml -m arista.eos.eos_config \
  -a "{\"parents\":[\"interface $EOS_PEER_IF\"],\"lines\":[\"no ip access-group CONVERG_T17_BGP in\"]}" \
  2>&1 | tee "$PROOF_ROOT/records/filter-detach.txt"
.venv-dev/bin/ansible eos-01 -i lab/inventory.yml -m arista.eos.eos_config \
  -a '{"lines":["no ip access-list CONVERG_T17_BGP"]}' \
  2>&1 | tee "$PROOF_ROOT/records/filter-delete.txt"
.venv-dev/bin/ansible eos-01 -i lab/inventory.yml -m arista.eos.eos_command \
  -a '{"commands":["clear ip bgp 10.100.0.1"]}' \
  2>&1 | tee "$PROOF_ROOT/records/recovery-clear-peer.txt"
.venv-dev/bin/ansible eos-01 -i lab/inventory.yml -m arista.eos.eos_command \
  -a "{\"commands\":[\"show running-config interfaces $EOS_PEER_IF\",\"show ip access-lists\",\"show ip bgp summary vrf default | json\"]}" \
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

## 8. Scenario 4: reject an unsupported task

This scenario can run alone after setup on a healthy lab. No test ACL may remain.
It applies the valid neighbors, then runs `ansible.builtin.shell` for inventory
host `eos-01`. That task uses a controller shell to issue SSH `show version` to
the real EOS device. It is not delegated to localhost. All vendor tasks and
converg reads still use `network_cli`.

```bash
run_scenario 4 lab/scenario-4-unsupported.yml
```

Expect the shell task itself to succeed and the two sessions to be healthy.
Expect `converg FAIL`, failure code `TASK_UNSUPPORTED`, and nonzero Ansible exit
at enforcement. The problem detail must identify the shell task on `eos-01`.
Depending on Ansible action resolution, the captured action name can be
`ansible.builtin.command`, which implements the shell action. Check the task
name and the shell playbook source as well as the captured action name.

Failed proof: the shell was skipped, was attributed to localhost, never read
EOS, or failed because of missing sshpass, SSH exec rejection, authentication,
or a connection error. `ignore_errors` lets the verifier report such failures;
it does not make them valid unsupported-task proof. A failed shell is classified
as `AUTOMATION_FAILED` before unsupported-action checking. Require
`TASK_UNSUPPORTED` with no unrelated failure codes and healthy device findings.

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
The phase 4 gate remains open until all five scenarios have reviewable live
proof and the filled transcript is committed.
