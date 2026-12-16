"""Autonomous agent loop: sense → hypothesize → verify → act → learn.

The loop is deliberately *not* trusted: it gathers proposals from the
hunting engine and funnels every consequential action through the
verified Policy Kernel and the ContainmentStateMachine.
"""

from __future__ import annotations

import structlog

from athena_ir.core.policy import ActionRequest, PolicyKernel
from athena_ir.core.state import ContainmentStateMachine, StateStore
from athena_ir.hunting.engine import HuntingEngine, Hypothesis
from athena_ir.ir.responder import Responder
from athena_ir.verify.monitor import InvariantMonitor

log = structlog.get_logger()


class AthenaAgent:
    def __init__(
        self,
        store: StateStore,
        kernel: PolicyKernel,
        hunter: HuntingEngine,
        responder: Responder,
        monitor: InvariantMonitor,
    ) -> None:
        self.store = store
        self.kernel = kernel
        self.hunter = hunter
        self.responder = responder
        self.monitor = monitor
        self._machine = ContainmentStateMachine()

    def run_cycle(self, telemetry: list[dict]) -> list[dict]:
        """One sense→act cycle. Returns an execution trace for audit."""
        trace: list[dict] = []
        self.monitor.begin_cycle()

        for obs in telemetry:
            self.hunter.ingest(obs)

        hypotheses: list[Hypothesis] = self.hunter.hypothesize()
        trace.append({"stage": "hypothesize", "count": len(hypotheses)})

        for hyp in hypotheses:
            for proposal in hyp.proposed_actions:
                req = ActionRequest(**proposal)
                decision = self.kernel.evaluate(req)
                trace.append(
                    {
                        "stage": "policy",
                        "hypothesis": hyp.id,
                        "action": req.action_type,
                        "target": req.target,
                        "allowed": decision.allowed,
                        "reason": decision.reason,
                    }
                )
                if not decision.allowed or decision.requires_human_approval:
                    continue
                result = self.responder.execute(req)
                trace.append({"stage": "execute", "result": result})

        self.monitor.end_cycle(trace)
        log.info("cycle complete", hypotheses=len(hypotheses), events=len(trace))
        return trace
