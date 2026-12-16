# Deployment Guide

## Local / evaluation

```bash
pip install -e ".[dev]"
pytest tests/ -q                 # verification suite
python -m athena_ir.demo         # full simulated scenario
```

## Docker compose (mock stack)

```bash
docker compose up --build
```

Brings up the engine plus mock EDR (`:9001`) and mock SIEM (`:9002`) so you
can inspect what the system would have done against real endpoints.

## Production integration

1. **EDR adapter** — implement the `EDRClient` protocol
   (`integrations/base.py`) against your vendor (CrowdStrike, SentinelOne,
   Defender for Endpoint, osquery fleet, …). Keep it *dumb*: the trusted
   core decides, the adapter only executes.
2. **SIEM / ITSM** — implement `SIEMClient` / `TicketingClient`; wire into
   `Responder`.
3. **Policy** — start conservative: `min_confidence: 0.85`,
   `max_blast_radius: 1`, all destructive actions in `human_approval_for`.
   Loosen only with measured false-positive rates.
4. **LLM planner** — set `ATHENA_LLM_PROVIDER=openai` and a model. Keep the
   mock planner as a fallback. The planner never receives EDR credentials.
5. **Protected hosts** — enumerate critical infrastructure in
   `configs/policies.yaml` (`protected_hosts`) before enabling autonomy.

## Rollout checklist

- [ ] All tests + TLC + Dafny pass in CI
- [ ] Mock integration runs the demo with zero invariant violations
- [ ] Blast radius = 1 for the first two weeks
- [ ] Every rollback exercised in staging at least once
- [ ] Evidence chain export (`verify.trace_checker`) validated by your SOC
- [ ] Alerting wired to `InvariantViolation` — treat it as a SEV-1 signal
