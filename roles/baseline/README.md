# converg.verify.baseline

Read each network device before the first change, so converg can check deletions and
compare the state before and after the change.

Add this role in an optional opening play for your network hosts, before any task
that changes a device. The `converg.verify.run` role refuses a baseline taken after
the first change. The `converg.verify.capture` callback must be enabled before the
playbook starts.

```yaml
- name: Read the devices before the change
  hosts: routers
  gather_facts: false
  roles:
    - converg.verify.baseline
```

The role takes no options. [Preservation](https://github.com/converg-collections/converg.verify/blob/v0.1.1/docs/design/reference/preservation.md)
explains what a baseline adds to the result.
