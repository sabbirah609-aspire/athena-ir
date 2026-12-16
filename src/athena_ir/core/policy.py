"""Deterministic Policy Kernel — the trust boundary of ATHENA-IR.

The LLM hunting agent (untrusted) may only *propose* ``ActionRequest``s.
This kernel decides admissibility using pure, deterministic rules loaded
from ``configs/policies.yaml``; the same rules are property-tested in
``tests/test_policy.py`` and mutation-checked in CI.

Nothing in the untrusted tier can bypass this kernel: containment actions
reach the EDR exclusively through ``PolicyKernel.evaluate``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import ClassVar

import yaml

from athena_ir.core.errors import PolicyViolation
from athena_ir.core.state import HostState, StateStore


@dataclass(frozen=True)
class ActionRequest:
    """A proposed (untrusted) action from the hunting agent."""

    action_type: str            # e.g. "isolate_host", "collect_triage", "block_ip"
    target: str                 # host id, ip, hash...
    confidence: float           # 0.0..1.0 from detector/agent agreement
    rationale: str = ""
    requires_human: bool = False
    rollback_plan: str | None = None
    metadata: dict = field(default_factory=dict)


@dataclass(frozen=True)
class Decision:
    allowed: bool
    request: ActionRequest
    reason: str = ""
    requires_human_approval: bool = False


class PolicyKernel:
    """Evaluates action requests against declarative policy.

    All rules are pure functions of (request, store); given the same
    inputs the kernel always returns the same Decision — required for
    auditability and for property-based testing.
    """

    DEFAULTS: ClassVar[dict] = {
        "min_confidence": 0.7,
        "require_rollback_plan_for": ["isolate_host", "kill_process", "block_ip"],
        "human_approval_for": ["isolate_fleet", "wipe_host"],
        "max_blast_radius": 3,
        "protected_hosts": [],   # hosts that may never be auto-contained
        "allowed_actions": [
            "collect_triage",
            "isolate_host",
            "kill_process",
            "block_ip",
            "open_ticket",
            "snapshot_host",
        ],
    }

    def __init__(self, store: StateStore, policy_path: str | None = None) -> None:
        self.store = store
        self.policy = dict(self.DEFAULTS)
        if policy_path:
            with open(policy_path, encoding="utf-8") as fh:
                loaded = yaml.safe_load(fh) or {}
            self.policy.update(loaded)

    def evaluate(self, req: ActionRequest) -> Decision:
        """Return an admissibility decision; raise nothing."""
        p = self.policy

        if req.action_type not in p["allowed_actions"]:
            return Decision(False, req, f"action '{req.action_type}' not allowed")

        if req.target in p["protected_hosts"] and req.action_type == "isolate_host":
            return Decision(False, req, "target is a protected host")

        if req.confidence < p["min_confidence"]:
            return Decision(
                False, req, f"confidence {req.confidence:.2f} < {p['min_confidence']}"
            )

        if req.action_type in p["require_rollback_plan_for"] and not req.rollback_plan:
            return Decision(False, req, "rollback plan required for this action")

        if req.action_type in p["human_approval_for"]:
            return Decision(
                True, req, "allowed, pending human approval", requires_human_approval=True
            )

        # Blast-radius pre-check: refusing here is cheap; the StateStore
        # enforces the same invariant at execution time (V1, Quarantine.dfy).
        if req.action_type == "isolate_host":
            host = self.store.get(req.target)
            if host.state is HostState.ISOLATED:
                return Decision(False, req, "host already isolated")
            contained = len(self.store.contained_hosts())
            if contained >= p["max_blast_radius"]:
                return Decision(False, req, "blast radius limit would be exceeded")

        if req.requires_human:
            return Decision(
                True, req, "allowed, pending human approval", requires_human_approval=True
            )

        return Decision(True, req, "allowed")

    def evaluate_or_raise(self, req: ActionRequest) -> Decision:
        d = self.evaluate(req)
        if not d.allowed:
            raise PolicyViolation(d.reason)
        return d
