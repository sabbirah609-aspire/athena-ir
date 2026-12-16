# ATHENA-IR — AI-Driven Autonomous Threat Hunting & Incident Response with Formal Verification

**ATHENA-IR** is an autonomous cyber-defense system that couples an LLM-orchestrated
threat-hunting agent with a *formally verified* containment core. Every autonomous
action the system takes is checked against machine-checked invariants before it is
executed — so speed never trades off against safety.

> *"Fast enough to outrun an attacker, rigorous enough to prove it won't destroy
the network it's defending."*

---

## Why this project exists

Autonomous incident-response agents are dangerous if unconstrained: an LLM with
EDR kill-switch access can mislabel a production workload as malware and take an
entire fleet offline. ATHENA-IR addresses this with a **verify-then-act** architecture:

1. The hunting agent proposes hypotheses and actions.
2. A deterministic, formally verified **Policy Kernel** decides what is admissible.
3. Containment operations are driven by a state machine proven (TLA+ / Dafny) to
   terminate, never deadlock, and never violate blast-radius invariants.
4. Every decision and its verification certificate are logged for audit.

## Architecture

```
                    ┌──────────────────────────────────────────────┐
                    │                  ATHENA-IR                    │
                    │                                               │
  Telemetry ──────▶ │  ┌──────────┐   ┌───────────────┐   ┌───────┐ │
  (EDR/SIEM/logs)   │  │ Ingestion │──▶│ Hunting Engine│──▶│Hypothe│ │
                    │  └──────────┘   │  (LLM agent)  │   │ses Q  │ │
                    │                 └───────────────┘   └───┬───┘ │
                    │                       │                  │      │
                    │  ┌──────────────────┼──────────────────▼──┐    │
                    │  │        Policy Kernel (FORMALLY VERIFIED) │    │
                    │  │  - TLA+ model-checked state machine      │    │
                    │  │  - Dafny-verified blast-radius bounds    │    │
                    │  │  - Runtime invariant monitor (ref. impl) │    │
                    │  └──────────────┬──────────────────────────┘    │
                    │                 ▼                                │
                    │  ┌───────────────────────────────┐  ┌─────────┐ │
                    │  │   Response Orchestrator       │  │ Evidence│ │
                    │  │  playbooks · containment ·    │─▶│ & Audit │ │
                    │  │  rollback                   │  │  chain  │ │
                    │  └───────────────────────────────┘  └─────────┘ │
                    │        ▼                                      │
                    │  ┌──────────────────────────────────────────┐  │
                    │  │  Integrations: EDR · SIEM · SOAR · ITSM  │  │
                    │  └──────────────────────────────────────────┘  │
                    └──────────────────────────────────────────────┘
```

See [docs/architecture.md](docs/architecture.md) for the full design.

## Key properties (with proof artifacts)

| Property | Where verified | Status |
|---|---|---|
| Containment state machine never deadlocks | `formal/sentinel.tla` + TLC | ✅ model-checked |
| Every containment path terminates | `formal/sentinel.tla` + TLC | ✅ model-checked |
| Blast radius never exceeds declared bound | `formal/dafny/Quarantine.dfy` | ✅ Dafny-verified |
| Rollback always restores pre-action state | Hypothesis property tests | ✅ property-tested |
| Policy decisions are deterministic & auditable | runtime monitor + audit chain | ✅ tested |

## Quickstart

```bash
# 1. Install (Python 3.11+)
pip install -e ".[dev]"

# 2. Run the property-based verification suite (no external provers needed)
pytest tests/ -q

# 3. Run the demo scenario (simulated telemetry, full hunt→contain→rollback loop)
python -m athena_ir.demo

# 4. Re-run the formal proofs (optional, requires TLC and Dafny)
./scripts/verify-formal.sh
```

With Docker:

```bash
docker compose up --build     # full stack: engine + mock EDR/SIEM
```

## Repository layout

```
athena-ir/
├── formal/            # TLA+ specs, Dafny proofs, model-checking configs
├── src/athena_ir/
│   ├── core/          # agent loop, deterministic policy kernel, state store
│   ├── hunting/       # hypothesis generation, hunt graph, LLM planner
│   ├── detection/     # feature extraction, anomaly scoring, ML detectors
│   ├── ir/            # playbooks, containment engine, evidence chain
│   ├── verify/        # runtime invariant monitor, trace checker
│   └── integrations/  # EDR / SIEM / ITSM connectors (mock + real adapters)
├── configs/           # policies and playbooks (declarative YAML)
├── tests/             # unit + property-based (Hypothesis) test suite
├── docs/              # architecture, threat model, verification guide, ADRs
└── .github/workflows/ # CI: tests, lint, formal verification, mutation
```

## Safety model

- The LLM **proposes**, the verified kernel **disposes**. The model can never
  directly execute a containment action — only the Policy Kernel can, and only
  for requests that satisfy every machine-checked invariant.
- All irreversible actions require escalation per `configs/policies.yaml`
  (e.g. fleet-wide isolation needs human approval).
- Full rollback: every containment action records a compensating action.

## Documentation

- [docs/architecture.md](docs/architecture.md) — system design and data flow
- [docs/threat-model.md](docs/threat-model.md) — what we're defending against
- [docs/formal-verification.md](docs/formal-verification.md) — how to read and re-run proofs
- [docs/deployment.md](docs/deployment.md) — production deployment guide
- [docs/api.md](docs/api.md) — programmatic API reference

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). All PRs must pass the test suite **and**
the formal-verification CI job.

## License

MIT — see [LICENSE](LICENSE).
