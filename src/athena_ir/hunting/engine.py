"""Hunting engine: turns telemetry into ranked hypotheses.

Pipeline per batch of observations:
  1. feature extraction + anomaly scoring (``detection``)
  2. graph correlation (``hunting.graph``)
  3. plan proposals (``core.planner`` — mock or LLM)
  4. hypothesis assembly (grouped by tactic)
"""

from __future__ import annotations

import structlog

from athena_ir.core.planner import PlannerBackend, default_planner
from athena_ir.detection.anomaly import AnomalyScorer
from athena_ir.hunting.graph import HuntGraph
from athena_ir.hunting.hypothesis import Evidence, Hypothesis

log = structlog.get_logger()


class HuntingEngine:
    def __init__(
        self,
        scorer: AnomalyScorer | None = None,
        graph: HuntGraph | None = None,
        planner: PlannerBackend | None = None,
    ) -> None:
        self.scorer = scorer or AnomalyScorer()
        self.graph = graph or HuntGraph()
        self.planner = planner or default_planner()
        self._pending: list[dict] = []

    def ingest(self, obs: dict) -> None:
        self._pending.append(obs)

    def hypothesize(self) -> list[Hypothesis]:
        if not self._pending:
            return []
        batch, self._pending = self._pending, []

        findings = self.scorer.score_batch(batch)
        for f in findings:
            if f.get("dst"):
                self.graph.observe(
                    f["host_id"], f["dst"], f.get("relation", "talks_to"), f["risk_score"]
                )

        proposals = self.planner.propose(findings, context="hunting cycle")
        hypotheses: dict[str, Hypothesis] = {}
        for f in findings:
            if f["risk_score"] < self.scorer.threshold:
                continue
            tactic = f.get("tactic", "unknown")
            ev = Evidence(
                source=f.get("source", "anomaly"),
                summary=f.get("summary", ""),
                risk_score=f["risk_score"],
                host_id=f["host_id"],
                tactic=tactic,
            )
            h = hypotheses.get(tactic)
            if h is None:
                h = Hypothesis(
                    statement=f"{tactic} activity detected",
                    confidence=0.0,
                )
                hypotheses[tactic] = h
            h.evidence.append(ev)
            h.confidence = max(h.confidence, ev.risk_score)

        for tactic, h in hypotheses.items():
            h.proposed_actions = [
                p for p in proposals if p.get("rationale", "").find(tactic) >= 0
            ] or proposals
            log.info("hypothesis", id=h.id, tactic=tactic, confidence=h.confidence)
        return list(hypotheses.values())
