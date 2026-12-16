# Architecture

## Design principle: verify-then-act

ATHENA-IR separates the system into two trust domains.

**Untrusted / advisory tier** — may be wrong, may be compromised, may hallucinate:

| Component | Role |
|---|---|
| `hunting.engine` | Correlates telemetry into hypotheses |
| `hunting.graph` | Entity-activity graph ranking |
| `core.planner` | LLM (or mock) proposing actions |
| `detection.*` | Anomaly/feature scoring |

**Trusted / verified tier** — deterministic, property-tested, formally specified:

| Component | Artifact |
|---|---|
| `core.policy.PolicyKernel` | Property-based tests + mutation CI |
| `core.state` / `ir.containment` | `formal/sentinel.tla` (TLC) |
| `core.state.StateStore` blast radius | `formal/dafny/Quarantine.dfy` |
| `ir.evidence` hash chain | Hypothesis property tests |
| `verify.monitor` | Executable counterpart of V1–V4 |

The only way an untrusted proposal affects the world is:

```
telemetry → features → anomaly score → hypothesis → proposal (ActionRequest)
                                                        │
                                                        ▼
                                            PolicyKernel.evaluate()
                                              (deterministic)
                                                        │ allowed
                                                        ▼
                                            ContainmentStateMachine
                                              + StateStore (V1)
                                                        │
                                                        ▼
                                              EDR / SIEM / ITSM
```

## Component detail

### Hunting engine (`hunting/`)

- Ingests raw telemetry events (dictionaries from any source adapter).
- `detection.features` maps events to normalized features: command entropy,
  process rarity vs. baseline, failed logins, egress volume, new services.
- `detection.anomaly` produces an explainable weighted score; an optional
  IsolationForest shadows it (`use_ml=True`) but shadow scores never gate
  actions alone.
- `hunting.graph` ranks entities by combined anomaly + degree centrality.
- `hunting.hypothesis` groups findings by tactic into hypotheses carrying
  proposed actions.

### Policy kernel (`core/policy.py`)

Pure function of (request, state, policy). Given the same inputs it always
returns the same `Decision` — this determinism is itself property-tested
(`test_kernel_determinism`). Rules: allow-list, confidence floor, protected
hosts, rollback-plan requirements, human-approval classes, blast-radius
pre-check.

### Containment (`ir/containment.py` + `core/state.py`)

The executable mirror of `formal/sentinel.tla`. Every execution walks
`evaluate → contain → confirm` (or `→ clear`), any failure returns the
machine to `idle`, and rollback uses the `(evaluating, rollback)` abort path
added for compensating previously confirmed containments.

### Evidence (`ir/evidence.py`)

Append-only SHA-256 hash chain over executed actions. Tamper-evidence is
property-tested: any mutation of a certificate breaks `verify()`.

### Runtime monitor (`verify/monitor.py`)

Re-checks invariants V1–V4 after every cycle. A failure here means a trusted
core bug or state tampering and halts the agent.

## Data flow per cycle

1. `AthenaAgent.run_cycle(telemetry)` ingests observations.
2. Hunting engine scores and hypothesizes.
3. Each proposed action becomes an `ActionRequest` → kernel decision.
4. Admitted actions execute through the containment engine; each produces an
   evidence certificate; SIEM/ticketing side-effects fire.
5. Monitor verifies all invariants over the resulting state.

## Extending

- New telemetry sources: write an adapter that yields event dicts; baseline
  store (`detection.models.BaselineStore`) learns process frequencies.
- New actions: add to `allowed_actions` in `configs/policies.yaml`, handle
  execution in `ContainmentEngine.execute`, extend TLA spec if it changes
  containment protocol structure.
- Real LLM planner: set `ATHENA_LLM_PROVIDER=openai`. Output schema is
  validated before it reaches the kernel; malformed output is dropped.
