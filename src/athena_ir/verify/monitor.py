"""Runtime invariant monitor — executable counterpart of the Dafny proofs.

Checks per cycle:
  V1  blast radius ≤ limit          (Quarantine.dfy: ContainmentBound)
  V2  every executed containment has a recorded rollback plan
  V3  every executed action has an evidence certificate
  V4  evidence hash chain verifies

An InvariantViolation from this module means the trusted core has a bug
or state has been tampered with; the agent halts by design.
"""

from __future__ import annotations

from athena_ir.core.errors import InvariantViolation
from athena_ir.core.state import HostState, StateStore
from athena_ir.ir.containment import ContainmentEngine
from athena_ir.ir.evidence import EvidenceChain


class InvariantMonitor:
    def __init__(
        self,
        store: StateStore,
        containment: ContainmentEngine,
        evidence: EvidenceChain,
    ) -> None:
        self.store = store
        self.containment = containment
        self.evidence = evidence
        self._trace: list[dict] = []

    def begin_cycle(self) -> None:
        self._trace = []

    def end_cycle(self, trace: list[dict]) -> None:
        self._trace = list(trace)
        self.check_all()

    def check_all(self) -> None:
        self.check_blast_radius()
        self.check_rollback_coverage()
        self.check_evidence_coverage()
        self.check_evidence_integrity()

    def check_blast_radius(self) -> None:
        contained = sum(
            1 for r in self.store._hosts.values() if r.state is HostState.ISOLATED
        )
        if contained > self.store.blast_radius_limit:
            raise InvariantViolation(f"V1 violated: {contained} contained > limit")

    def check_rollback_coverage(self) -> None:
        for rec in self.containment.history:
            if rec.action_type == "isolate_host" and rec.success and rec.rollback is None:
                raise InvariantViolation("V2 violated: containment without rollback plan")

    def check_evidence_coverage(self) -> None:
        executed = sum(1 for e in self._trace if e.get("stage") == "execute")
        if executed > len(self.evidence.certificates):
            raise InvariantViolation("V3 violated: executed action without certificate")

    def check_evidence_integrity(self) -> None:
        if not self.evidence.verify():
            raise InvariantViolation("V4 violated: evidence chain integrity failure")
