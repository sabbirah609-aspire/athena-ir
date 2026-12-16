"""Anomaly scoring over extracted features.

A transparent, weighted linear scorer is used by default so every score
is explainable (required for policy admissibility and audit). An optional
IsolationForest backend (``use_ml=True``) can shadow-score for comparison;
shadow scores never gate actions on their own.
"""

from __future__ import annotations

import numpy as np

from athena_ir.detection.features import EventFeatures, extract_features

WEIGHTS = {
    "entropy": 0.20,
    "rarity": 0.20,
    "failed_logins": 0.25,
    "egress_bytes": 0.25,
    "new_services": 0.10,
}


class AnomalyScorer:
    def __init__(self, threshold: float = 0.7, use_ml: bool = False) -> None:
        self.threshold = threshold
        self.use_ml = use_ml
        self._ml = None
        if use_ml:
            from sklearn.ensemble import IsolationForest

            self._ml = IsolationForest(n_estimators=100, random_state=0)

    def score(self, event: dict) -> dict:
        f = extract_features(event)
        vec = np.array(
            [[f.entropy, f.rarity, f.failed_logins, f.egress_bytes, f.new_services]]
        )
        explainable = float((vec @ np.array(list(WEIGHTS.values())))[0])
        score = min(max(explainable, 0.0), 1.0)
        if self._ml is not None:
            self._ml.fit(np.vstack([vec, np.zeros_like(vec), np.ones_like(vec)]))
            shadow = float(-self._ml.decision_function(vec)[0])
            score = min(max(0.7 * score + 0.3 * (shadow + 1) / 2, 0.0), 1.0)
        return {
            "host_id": f.host_id,
            "risk_score": score,
            "tactic": f.tactic or self._guess_tactic(f),
            "summary": (
                f"entropy={f.entropy:.2f} rarity={f.rarity:.2f} "
                f"failed_logins={f.failed_logins:.2f} egress={f.egress_bytes:.2f}"
            ),
            "dst": f.dst,
            "relation": event.get("relation", "talks_to"),
            "source": "anomaly+ml" if self._ml else "anomaly",
        }

    def score_batch(self, events: list[dict]) -> list[dict]:
        return [self.score(e) for e in events]

    @staticmethod
    def _guess_tactic(f: EventFeatures) -> str:
        if f.egress_bytes > 0.7:
            return "exfiltration"
        if f.failed_logins > 0.5:
            return "lateral_movement"
        if f.entropy > 0.6 and f.rarity > 0.5:
            return "ransomware"
        return "suspicious_activity"
