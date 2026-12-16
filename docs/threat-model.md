# Threat Model

## Assets

1. **Fleet availability** — false positives must not take production offline.
2. **Blast radius of any single decision** — one bad containment must not
   cascade.
3. **Audit integrity** — post-incident analysis must be able to trust the log.
4. **The agent itself** — an attacker who influences the LLM or telemetry must
   not gain an execution path to EDR controls.

## Adversary capabilities considered

| # | Threat | Mitigation |
|---|---|---|
| T1 | Prompt injection against the LLM planner (malicious strings in telemetry) | Planner output is schema-validated, treated as untrusted proposals, and must pass the deterministic kernel. Injection can at most *propose*; it cannot *execute*. |
| T2 | Detector manipulation (score inflation to force containment) | Confidence floor + rollback-plan requirement + blast-radius bound limit worst-case damage to ≤ N hosts. |
| T3 | Telemetry poisoning (crafted events to get a benign host isolated) | Explainable scoring (no opaque gating), protected-hosts list, human-approval classes for irreversible actions. |
| T4 | Tampering with the audit log | Hash chain: any edit breaks `EvidenceChain.verify()`; monitor raises on verification failure (V4). |
| T5 | Race conditions / concurrent containment storms | `StateStore` locking + atomic blast-radius check-and-set; state machine transitions are total per phase (TLC-checked). |
| T6 | Bug in the trusted core itself | Formal specs + property tests + CI mutation-checking: mutations to the kernel or state machine must be caught by the verification suite. |

## Out of scope (documented honestly)

- EDR compromise itself (we assume the EDR API is authenticating).
- Data-plane exfiltration prevention (ATHENA-IR is a control-plane system).
- Host-level forensics accuracy — triage collection quality depends on the
  EDR adapter, not this repository.

## Fail-safe posture

When invariants cannot be verified, the system halts rather than continues
acting autonomously (`InvariantViolation` propagates out of `run_cycle`).
Deny-by-default is the policy kernel's only default.
