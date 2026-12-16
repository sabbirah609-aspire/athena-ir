"""Hypothesis model for threat hunting."""

from __future__ import annotations

import itertools
from dataclasses import dataclass, field

_ids = itertools.count(1)


@dataclass
class Evidence:
    source: str          # detector / telemetry source
    summary: str
    risk_score: float    # 0.0..1.0
    host_id: str = ""
    tactic: str = ""


@dataclass
class Hypothesis:
    """A hunt hypothesis with supporting evidence and proposed actions.

    Hypotheses are *advisory*: they carry no authority until the Policy
    Kernel admits their proposed actions.
    """

    statement: str
    confidence: float
    evidence: list[Evidence] = field(default_factory=list)
    proposed_actions: list[dict] = field(default_factory=list)
    id: str = field(default_factory=lambda: f"H{next(_ids):04d}")

    def merge(self, other: "Hypothesis") -> "Hypothesis":
        ev = self.evidence + other.evidence
        conf = max(self.confidence, other.confidence)
        return Hypothesis(
            statement=self.statement,
            confidence=conf,
            evidence=ev,
            proposed_actions=self.proposed_actions or other.proposed_actions,
        )
