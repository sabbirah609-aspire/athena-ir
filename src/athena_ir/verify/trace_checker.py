"""Offline trace checker: validate recorded agent traces against invariants.

Re-running this over exported traces is how you audit what the system did
after the fact (e.g. for compliance). Traces are JSON lists produced by
``AthenaAgent.run_cycle``.
"""

from __future__ import annotations

import json
from pathlib import Path


def check_trace(trace: list[dict], *, max_blast_radius: int) -> list[str]:
    """Return a list of invariant violations found in a recorded trace."""
    violations: list[str] = []
    contained: set[str] = set()
    executed = 0
    for event in trace:
        stage = event.get("stage")
        if stage == "policy" and event.get("action") == "isolate_host" and event.get("allowed"):
            target = event["target"]
            if target in contained:
                violations.append(f"duplicate containment of {target}")
            contained.add(target)
            if len(contained) > max_blast_radius:
                violations.append(f"blast radius exceeded: {len(contained)} > {max_blast_radius}")
        elif stage == "execute":
            executed += 1
    if executed == 0 and any(e.get("stage") == "policy" and e.get("allowed") for e in trace):
        violations.append("policy admitted actions but none executed")
    return violations


def check_trace_file(path: Path | str, *, max_blast_radius: int = 3) -> list[str]:
    return check_trace(json.loads(Path(path).read_text()), max_blast_radius=max_blast_radius)
