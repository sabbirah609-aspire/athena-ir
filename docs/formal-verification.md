# Formal Verification Guide

ATHENA-IR uses three verification layers, from strongest to lightest:

1. **TLA+ model checking** (protocol correctness)
2. **Dafny verification** (numeric invariant)
3. **Property-based testing + mutation CI** (implementation fidelity)

## 1. TLA+ — the containment protocol

`formal/sentinel.tla` models the protocol with three variables (`phase`,
`contained`, `evaluated`) over hosts `h1..h4` with `MaxBlast = 2`
(`formal/cfg/sentinel.cfg`).

Checked by TLC:

- **`TypeInvariant`** — variables always well-typed.
- **`BlastRadiusBound`** — `Cardinality(contained) <= MaxBlast` in every
  reachable state.
- **`ContainmentOnlyAfterEval`** — containment only follows evaluation.
- **Deadlock freedom** — TLC's default check: `Next` is always enabled from
  every reachable state (termination follows from the finite state space).

Re-run:

```bash
java -cp tla2tools.jar tlc2.TLC -config formal/cfg/sentinel.cfg formal/sentinel.tla
```

**Keeping code and spec in sync:** `_TRANSITIONS` in `core/state.py` is the
executable counterpart of the spec's `Next`. Any change to one must change
the other; CI runs TLC on every push.

## 2. Dafny — the blast-radius bound

`formal/dafny/Quarantine.dfy` proves:

- `Contain` never lets the contained count exceed the limit (refusal is
  provably safe because at-limit is the only refusal case).
- `Release` monotonically decreases containment volume.
- `FullRollback` always returns to a valid zero-containment state.

This is the exact logic implemented by `StateStore.contain/release`.

Re-run: `dafny verify formal/dafny/Quarantine.dfy`

## 3. Property tests + mutation checking

`tests/test_hypothesis_properties.py` checks, for *arbitrary* inputs:

- kernel determinism (auditability),
- blast radius never exceeded under any request sequence (V1),
- rollback always drains containment (P4),
- evidence chain integrity under tampering (V4).

`scripts/mutation-check.sh` (CI job `mutation-check`) applies semantic
mutations to the trusted core (flip blast-radius comparison, drop rollback
requirement, break determinism) and asserts the test suite kills every
mutant. If a change to the trusted core isn't caught by tests, CI fails.

## Invariant index

| ID | Statement | Proof |
|---|---|---|
| V1 | contained ≤ blast radius | Dafny + TLA + property tests |
| V2 | every containment has a rollback plan | monitor + unit tests |
| V3 | every execution has an evidence certificate | monitor + unit tests |
| V4 | evidence hash chain is tamper-evident | property tests |
| P-de | kernel decisions are deterministic | property tests |
| P-t  | protocol deadlock-free & terminating | TLC |
