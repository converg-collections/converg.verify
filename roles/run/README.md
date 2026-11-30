# converg.verify.run

Verify network changes from executed Ansible tasks and independent device evidence.

Add this role in a final play for `localhost`, after your configuration plays. It
runs the steps `converg.verify.seal`, `converg.verify.observe` (once per affected
device), `converg.verify.decide` and `converg.verify.enforce` in that order. It
publishes `converg_result`, writes one evidence file, and in `enforce` mode fails the
play when the verdict is not PASS.

The `converg.verify.capture` callback must be enabled before the playbook starts.

```yaml
- name: Verify the network change
  hosts: localhost
  gather_facts: false
  roles:
    - converg.verify.run
```

The options are `converg_mode` (`enforce` or `audit`), `converg_preservation` and
`converg_artifact_dir`. Run `ansible-doc -t role converg.verify.run` for the full
argument specification, and read the
[verification guide](../../docs/docsite/rst/guide_verify.rst).
