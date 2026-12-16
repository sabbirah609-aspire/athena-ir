"""LLM planner abstraction.

The planner turns evidence into structured action proposals. The default
backend is a deterministic mock so the system is fully runnable and
testable offline; set ATHENA_LLM_PROVIDER=openai to use a real model.
In both cases output is untrusted proposals only.
"""

from __future__ import annotations

import os
from typing import ClassVar, Protocol


class PlannerBackend(Protocol):
    def propose(self, evidence: list[dict], context: str) -> list[dict]:
        """Return a list of proposal dicts matching ActionRequest fields."""
        ...


class MockPlanner:
    """Deterministic heuristic planner (default; no network needed)."""

    HIGH_RISK: ClassVar[set[str]] = {"ransomware", "lateral_movement", "c2_beacon", "exfiltration"}

    def propose(self, evidence: list[dict], context: str) -> list[dict]:
        proposals: list[dict] = []
        for ev in evidence:
            score = float(ev.get("risk_score", 0.0))
            tactic = str(ev.get("tactic", ""))
            host = str(ev.get("host_id", ""))
            if score >= 0.9 and tactic in self.HIGH_RISK:
                proposals.append(
                    {
                        "action_type": "isolate_host",
                        "target": host,
                        "confidence": score,
                        "rationale": f"{tactic} behavior on {host}",
                        "rollback_plan": f"release network isolation on {host}",
                    }
                )
            elif score >= 0.7:
                proposals.append(
                    {
                        "action_type": "collect_triage",
                        "target": host,
                        "confidence": score,
                        "rationale": f"suspicious {tactic} activity",
                        "rollback_plan": None,
                    }
                )
        return proposals


class OpenAIPlanner:
    def __init__(self, model: str | None = None) -> None:
        from openai import OpenAI  # imported lazily; optional dependency

        self._client = OpenAI()
        self._model = model or os.getenv("ATHENA_MODEL", "gpt-4o-mini")

    def propose(self, evidence: list[dict], context: str) -> list[dict]:
        resp = self._client.chat.completions.create(
            model=self._model,
            response_format={"type": "json_object"},
            messages=[
                {
                    "role": "system",
                    "content": (
                        "You are a threat-hunting planner. Given evidence, output a "
                        "JSON object {'proposals': [...]} where each proposal has "
                        "fields: action_type, target, confidence (0-1), rationale, "
                        "rollback_plan. Only propose actions from the allowed set: "
                        "collect_triage, isolate_host, kill_process, block_ip, "
                        "open_ticket, snapshot_host. Never output anything else."
                    ),
                },
                {"role": "user", "content": f"Context: {context}\nEvidence: {evidence}"},
            ],
        )
        import json

        data = json.loads(resp.choices[0].message.content or "{}")
        return list(data.get("proposals", []))


def default_planner() -> PlannerBackend:
    if os.getenv("ATHENA_LLM_PROVIDER", "mock") == "openai":
        return OpenAIPlanner()
    return MockPlanner()
