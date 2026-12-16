# ADR 0001: The Policy Kernel must be deterministic

## Status
Accepted

## Context
The LLM planner produces nondeterministic proposals. If admissibility were
also nondeterministic (e.g. time-dependent, random tie-breaking, unordered
set iteration), auditing "why was host X isolated?" would be impossible and
property-based testing of the trust boundary would be meaningless.

## Decision
`PolicyKernel.evaluate` is a pure function of (request, store snapshot,
policy dict). No clock, no randomness, no I/O. Determinism is enforced by a
Hypothesis property test (`test_kernel_determinism`) and mutation CI.

## Consequences
- Same input ⇒ same decision, always. Audit replay works.
- Blast-radius pre-checks read state but never mutate it.
- Any future feature that needs nondeterminism (sampling, A/B) must live in
  the untrusted tier, never in the kernel.
