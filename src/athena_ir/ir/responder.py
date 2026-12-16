"""Responder: executes admitted actions across integrations.

Admissibility is decided by the Policy Kernel *before* anything reaches
this class; this class only dispatches and records evidence.
"""

from __future__ import annotations

import structlog

from athena_ir.core.policy import ActionRequest
from athena_ir.core.state import StateStore
from athena_ir.integrations.base import EDRClient, SIEMClient, TicketingClient
from athena_ir.ir.containment import ContainmentEngine
from athena_ir.ir.evidence import EvidenceChain

log = structlog.get_logger()


class Responder:
    def __init__(
        self,
        store: StateStore,
        containment: ContainmentEngine,
        edr: EDRClient,
        siem: SIEMClient | None = None,
        ticketing: TicketingClient | None = None,
        evidence: EvidenceChain | None = None,
    ) -> None:
        self.store = store
        self.containment = containment
        self.edr = edr
        self.siem = siem
        self.ticketing = ticketing
        self.evidence = evidence or EvidenceChain()

    def execute(self, req: ActionRequest) -> dict:
        rec = self.containment.execute(req)
        cert = self.evidence.record(
            action=req.action_type,
            target=req.target,
            rationale=req.rationale,
            allowed=True,
        )
        if self.siem:
            self.siem.emit("athena.action", {"action": req.action_type, "target": req.target})
        if self.ticketing and req.action_type in {"isolate_host", "kill_process"}:
            self.ticketing.open_ticket(
                title=f"[ATHENA] {req.action_type} on {req.target}",
                body=req.rationale,
            )
        log.info("action executed", action=req.action_type, target=req.target)
        return {"success": rec.success, "evidence_id": cert.id}
