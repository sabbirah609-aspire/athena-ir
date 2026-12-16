# API Reference

## Core

### `athena_ir.core.policy.PolicyKernel`
- `evaluate(req: ActionRequest) -> Decision` — pure admissibility check.
- `evaluate_or_raise(req) -> Decision` — raises `PolicyViolation`.

### `athena_ir.core.policy.ActionRequest`
Fields: `action_type`, `target`, `confidence` (0–1), `rationale`,
`requires_human`, `rollback_plan`, `metadata`.

### `athena_ir.core.state.StateStore`
- `mark_suspect(host_id)`, `contain(host_id)` (enforces V1),
  `release(host_id, rolled_back=True)`, `contained_hosts()`.

### `athena_ir.core.state.ContainmentStateMachine`
- `fire(event: str) -> ContainmentPhase` — legal events per phase:
  `evaluate`, `contain`, `clear`, `rollback`, `confirm`, `finish_rollback`.
- Raises `InvariantViolation` on illegal transitions.

## Hunting

### `athena_ir.hunting.engine.HuntingEngine`
- `ingest(obs: dict)`, `hypothesize() -> list[Hypothesis]`.

### `athena_ir.detection.anomaly.AnomalyScorer`
- `score(event: dict) -> dict` — features + explainable score.
- `score_batch(events) -> list[dict]`.

## Response

### `athena_ir.ir.containment.ContainmentEngine`
- `execute(req: ActionRequest) -> ExecutionRecord`
- `rollback(rec: ExecutionRecord) -> ExecutionRecord`

### `athena_ir.ir.evidence.EvidenceChain`
- `record(...) -> EvidenceCertificate`
- `verify() -> bool` — recompute chain integrity.

## Verification

### `athena_ir.verify.monitor.InvariantMonitor`
- `begin_cycle()` / `end_cycle(trace)` — checks V1–V4.

### `athena_ir.verify.trace_checker`
- `check_trace(trace, max_blast_radius) -> list[str]` — offline audit of
  recorded traces.

## Agent

### `athena_ir.core.agent.AthenaAgent`
- `run_cycle(telemetry: list[dict]) -> list[dict]` — one full
  sense→hypothesize→policy→execute cycle; returns the audit trace.
