# Security Policy

## Reporting a vulnerability

Do **not** open a public issue for security bugs in the trusted core
(policy kernel, state machine, evidence chain). Email the maintainers
(see GitHub profile) or use private vulnerability reporting on GitHub.

Include: affected component, invariant impacted (V1–V4 / P-de / P-t),
reproduction, and whether `scripts/verify-formal.sh` still passes.

## Scope

- In-scope: anything that lets untrusted input bypass the Policy Kernel,
  exceed the blast-radius bound, forge/tamper evidence, or deadlock the
  containment protocol.
- The mock integrations are test scaffolding, not security boundaries.

## Coordinated disclosure

We follow 90-day coordinated disclosure. Invariant violations found at
runtime (`InvariantViolation` raised) should be treated as SEV-1 by
operators and reported immediately.
