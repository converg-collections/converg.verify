# Security policy

Converg is pre-release software. Security fixes currently target the development
branch. No released version has a support commitment yet.

## Report a vulnerability

Do not post credentials, private device output, or exploit details in a public issue.
If the repository's Security tab offers **Report a vulnerability**, use that private
channel. Otherwise, open an issue requesting a private contact from `@eparenti`,
without technical details, and wait for that contact before sending the report.

Include the affected commit, environment versions, expected behavior, observed
behavior, and a minimal reproduction with synthetic values. A verification PASS
based on missing, altered, or unrelated evidence is a security concern.

## Boundaries

Converg reads devices using the job's credentials and writes evidence on the
controller. Protect those credentials and restrict access to retained artifacts.
An evidence digest needs an independently retained trusted record to detect later
changes. Read [the architecture and threat model](docs/design/design.md) and
[the coverage contract](docs/design/reference/scoped-pass-coverage.md).

Automated checks do not replace a security review or establish production approval.
