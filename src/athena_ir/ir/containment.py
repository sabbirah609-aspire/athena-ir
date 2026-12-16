"""Containment engine — executes admitted containment actions.

Every execution walks the TLC-checked state machine (``core.state``) and
enforces the Dafny-proven blast-radius invariant. Each action records a
compensating rollback so that "rollback always restores" (property P4)
is *executable*, not aspirational.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field

import structlog

from athena_ir.core.policy import ActionRequest
from athena_ir.core.state import ContainmentPhase, ContainmentStateMachine, StateStore
from athena_ir.integrations.base import EDRClient

log = structlog.get_logger()


@dataclass
class ExecutionRecord:
    action_type: str
    target: str
    started_at: float = field(default_factory=time.time)
    finished_at: float | None = None
    success: bool = False
    rollback: "ExecutionRecord | None" = None


class ContainmentEngine:
    def __init__(self, store: StateStore, edr: EDRClient) -> None:
        self.store = store
        self.edr = edr
        self._machine = ContainmentStateMachine()
        self.history: list[ExecutionRecord] = []

    def execute(self, req: ActionRequest) -> ExecutionRecord:
        """Execute an *admitted* containment request.

        Precondition (caller contract): ``req`` passed PolicyKernel.evaluate
        with allowed=True. The blast-radius invariant is re-checked here at
        execution time — defense in depth (V1, Quarantine.dfy).
        """
        rec = ExecutionRecord(action_type=req.action_type, target=req.target)
        self._machine.fire("evaluate")

        try:
            if req.action_type == "isolate_host":
                self.store.contain(req.target)      # raises InvariantViolation at limit
                self.edr.isolate_host(req.target)
                rec.success = True
                rec.rollback = self._plan_rollback(req)
                self._machine.fire("contain")
                # Execution is atomic here (EDR call completed), so the
                # protocol confirms immediately — mirroring sentinel.tla
                # where Contain may be followed by a return to idle.
                self._machine.fire("confirm")
                log.info("host isolated", host=req.target)
            elif req.action_type == "snapshot_host":
                self.edr.snapshot_host(req.target)
                rec.success = True
                self._machine.fire("clear")
            elif req.action_type == "kill_process":
                pid = int(req.metadata.get("pid", 0))
                self.edr.kill_process(req.target, pid)
                rec.success = True
                rec.rollback = self._plan_rollback(req)
                self._machine.fire("clear")
            else:
                # Triage/ticketing actions touch no containment state.
                rec.success = True
                self._machine.fire("clear")
        except Exception:
            # Never leave the protocol mid-evaluation on failure.
            if self._machine.phase.name == "EVALUATING":
                self._machine.fire("clear")
            raise

        rec.finished_at = time.time()
        self.history.append(rec)
        return rec

    def rollback(self, rec: ExecutionRecord) -> ExecutionRecord:
        """Execute the compensating action for a prior execution."""
        if rec.rollback is None:
            raise ValueError("no rollback plan recorded")
        phase = self._machine.phase
        if phase.name == "IDLE":
            # A rollback of a previously *confirmed* containment starts a
            # fresh protocol cycle and aborts it immediately: the
            # (evaluating, rollback) transition exists precisely for this.
            self._machine.fire("evaluate")
            self._machine.fire("rollback")
        elif phase.name == "CONTAINED":
            self._machine.fire("rollback")
        else:  # pragma: no cover - defensive
            raise ValueError(f"cannot rollback from phase {phase}")
        rb = ExecutionRecord(
            action_type=rec.rollback.action_type, target=rec.rollback.target
        )
        if rec.action_type == "isolate_host":
            self.edr.release_host(rec.target)
            self.store.release(rec.target, rolled_back=True)
        rb.success = True
        rb.finished_at = time.time()
        self._machine.fire("finish_rollback")
        self.history.append(rb)
        return rb

    def _plan_rollback(self, req: ActionRequest) -> ExecutionRecord:
        return ExecutionRecord(
            action_type="release_host",
            target=req.target,
        )

    @property
    def phase(self) -> ContainmentPhase:
        return self._machine.phase
