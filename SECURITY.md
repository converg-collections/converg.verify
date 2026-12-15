# Security policy

## Supported versions

The latest release receives security fixes. That is 0.1.x today.

| Version | Security fixes |
| --- | --- |
| 0.1.x | Yes |

## Report a vulnerability

Report vulnerabilities privately through GitHub private vulnerability reporting
on this repository: open its **Security** tab and select **Report a vulnerability**. Only the
maintainers can read the report. Do not post credentials, private device output, or
exploit details in a public issue.

Include the affected version or commit, environment versions, expected behavior, observed
behavior, and a minimal reproduction with synthetic values. A verification PASS
based on missing, altered, or unrelated evidence is a security concern.

## Boundaries

Converg reads devices using the job's credentials and writes evidence on the
controller. Protect those credentials and restrict access to retained artifacts.
An evidence digest needs an independently retained trusted record to detect later
changes. Read [the architecture and threat model](https://github.com/converg-collections/converg.verify/blob/v0.1.0/docs/design/design.md) and
[the coverage contract](https://github.com/converg-collections/converg.verify/blob/v0.1.0/docs/design/reference/scoped-pass-coverage.md).

Automated checks do not replace a security review or establish production approval.
