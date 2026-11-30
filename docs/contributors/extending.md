# Extend converg: a field, a module or a platform

This guide is for contributors who want converg to verify something it does not
verify yet. The most common requests are a field of a module converg already reads,
a new resource module such as `cisco.ios.ios_static_routes`, and a new platform such
as NX-OS. All three follow one rule: **converg never claims a value from a device
read it has not seen on a real device.** Read the
[glossary](../glossary.md) first if a term below is new to you.

Open an issue before a large change, so the approach can be agreed first.

## How the pieces fit

Every name below is a Python module under `plugins/plugin_utils/`.

| Layer | Where | What it does |
| --- | --- | --- |
| Adapter | a class in `bindings/*_fields.py` or `bindings/<platform>_<service>.py` | Reads one Ansible action's captured arguments and turns them into assertions about subjects. One adapter per exact action name, such as `cisco.ios.ios_acl_interfaces`. |
| Category | `categories/<service>.py` | The vendor-neutral model of one kind of subject: what intent may state (attributes), what a read returns (fact fields and their roles), which obligations a change implies (claim kinds), and how each obligation is checked (rows). |
| Pack | `packs/<platform>.py` | One per platform. It declares the network OS name and aliases, the module prefix, the read-only command module, and reads every category shares, such as the device clock and the interface configuration. A pack never decides a verdict. |
| Binding | `bindings/<platform>_<service>.py` | Joins one category to one platform. It declares the device reads (command, parser, certification), the admissions (which attributes may be claimed on this platform), and the adapters for that platform's modules. |
| Manifest | `manifest.py` | The explicit, ordered list of categories, bindings and packs. It is generated; never edit it by hand. |
| Catalogue | `catalogue.py` | Prints what is supported from the declarations above. The [supported modules page](../user/supported-modules.md) is generated from it. |

A run uses them in this order. The capture callback records each task and keeps
argument values only for the paths the task's adapter lists in `claimed_fields`.
The adapter turns those values into assertions. The category composes the
assertions of all tasks into intent and derives obligations, each with typed rows
(an expected value such as `Equals` or `OrderedSubsequence`, and an evidence
ceiling). The binding's reads run on the device through the pack's command module,
and the category's `decode` turns the parsed output into fact records. The engine
evaluates each row against the facts. Vendor knowledge stays in adapters, packs
and bindings; the core that decides never imports a pack.

`docs/design/reference/intent-contract.md` describes the contract in detail. Print the
current catalogue with:

```sh
PYTHONPATH=.collections .venv-dev/bin/python -m ansible_collections.converg.verify.plugins.plugin_utils.catalogue
```

## The capture and certification rule

A parser written from documentation is a guess. converg admits a claim only when
real device output backs it:

- A `Read` sets `certified=True` only when committed captures of that exact
  command, on that platform and software version, back its parser. The binding
  names those captures in its certification text.
- Each `Admission` in a binding names the attribute, a justification, a **negative
  capture** (a real capture that would refute the claim, so the parser is shown to
  tell a failure from a success), and the command and field a person can read to
  check the claim by hand. `engine.validate_admission` refuses an admission that
  lacks any of these, or whose read is not certified.
- A `Read` declares `enumerates`: whether the command lists every subject of its
  cell. Only an enumerating read can prove that a subject is absent.
- A word or line the parser does not recognize becomes an unreadable part with a
  reason, never a guessed value. The row then reports UNKNOWN.
- A test input that is not real device output is labelled `SYNTHETIC` in the test.

A field without an admission is not an error. converg reports it as unclaimed
coverage with a reason, and a PASS never covers it.

## Record a device capture

1. Run the read command on a real device or a vendor lab image. The topology in
   [`lab/`](../../lab/README.md) gives a starting point. Set `terminal length 0`.
2. Keep the output byte for byte. Remove only the echo of the command and the
   trailing prompt. Convert CRLF line endings to LF, which is what
   `ansible.netcommon.network_cli` returns.
3. Use lab values. A capture must not contain credentials, keys, community strings
   or addresses you cannot share. If a command prints a secret, capture a different
   command or a configuration without the secret.
4. Save it under `tests/unit/fixtures/`, in a folder for the capture session when
   there are several files.
5. Add an entry to `tests/unit/fixtures/CAPTURE-NOTES.md`: the device platform and
   exact software version, the command, the date and time in UTC, how it was
   captured, and what the capture shows (for example "the session is Idle after the
   far end was shut").

Capture both the success and the failure you want converg to tell apart. A pair of
captures before and after a change is usually the strongest evidence.

## Add a field to a module converg already reads

1. In the category, add the attribute (its kind and value domain) and the fact
   field (its role: key, config-echo, state, witness or counter). Add or extend the
   claim kind and the rows that check it.
2. In each platform's binding, parse the field from a certified read and add an
   `Admission` with its negative capture.
3. In the adapter, add the argument path to `claimed_fields` and extract its value.
   Without this the capture callback never stores the value.
4. Add tests: the parser against the real captures, the adapter against the
   module's argument shape, and a verdict test where the negative capture refutes
   the claim.
5. Regenerate the supported modules page (see below) and add a changelog fragment.

## Add a resource module for a service converg already supports

1. Write an adapter class. Model it on an existing one, such as
   `AclInterfacesAdapter` in `bindings/acl_attachment_fields.py`. It declares:
   - `states`, the resource states it supports, and `state_reasons`, a reason for
     each state it refuses;
   - `claimed_fields`, the argument paths whose values are stored;
   - `argspec_module` and `argspec_class`, the vendor argument specification, so
     aliases resolve to canonical paths;
   - `extract`, `supports`, `subject_keys` and `to_assertions`.
2. Register the adapter in the binding's `adapters` mapping, keyed by the exact
   action name. One action has exactly one adapter across all bindings.
3. Record the vendor files the module runs, so a later vendor release that changes
   them is noticed:
   `.venv-dev/bin/python scripts/vendor_fingerprint.py record --path <collections root>`.
   Then run `.venv-dev/bin/python scripts/check_vendor_imports.py`.
4. Add tests and a changelog fragment, and regenerate the supported modules page.

## Add a platform

1. Add `packs/<platform>.py` with a `Platform` declaration and a `PlatformPack`.
   Give the canonical network OS name (for example `cisco.nxos.nxos`), its aliases,
   the module prefix, the command module that runs reads, the read-only actions,
   and the shared reads every category may use (the device clock and the interface
   configuration).
2. Add the platform's interface name table beside the existing ones
   (`packs/ios_interfaces.py`, `packs/eos_interfaces.py`). Every entry names its
   source and the captures that certify it.
3. Add a binding for each category the platform supports, with certified reads,
   admissions and adapters as above. Start with one service.
4. Register the new modules: add them to the lists in
   `plugins/plugin_utils/kit/manifest_build.py`, then regenerate and check the
   manifest:

   ```sh
   .venv-dev/bin/python scripts/kit_manifest.py
   .venv-dev/bin/python scripts/kit_manifest.py --check
   ```

5. Pin the lowest tested vendor collection in
   `tests/requirements/collections-floor.yml`, add it to
   `collections-newest.yml`, and update `docs/user/compatibility.md`.

## Add a service

A new service is a new category module in `categories/` that exports `CATEGORY`,
plus a binding for each platform. Declare its preservation rule (what "this subject
stayed healthy" means) in `PreservationSpec`. Register the category in
`kit/manifest_build.py` as for a platform. Reuse the existing services as models:
`acl_attachment` is small and complete.

`plugins/plugin_utils/services/` and `plugins/plugin_utils/platforms/` hold a
declaration format that the manifest builder scans. No service uses it yet. Follow
the existing modules until it is in use.

## Before you open the pull request

- `.venv-dev/bin/python scripts/kit_manifest.py --check` prints `manifest matches`.
- The supported modules page is current:
  `.venv-dev/bin/python scripts/supported_modules.py --check`.
- The tests of the files you changed pass. CONTRIBUTING.md explains the quick
  check and the full check.
- If your change alters recorded behavior on purpose, follow "When your change
  alters recorded behavior" in CONTRIBUTING.md.
- If you changed a guarded check in `plugins/`, add or update a mutation test (see
  CONTRIBUTING.md).
- Every commit is signed off.
