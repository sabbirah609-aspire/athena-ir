"""Feature extraction from raw telemetry events."""

from __future__ import annotations

import math
from dataclasses import dataclass


@dataclass(frozen=True)
class EventFeatures:
    host_id: str
    entropy: float          # Shannon entropy of command/payload strings
    rarity: float           # inverse frequency of process name (0..1)
    failed_logins: float    # normalized failed-login count
    egress_bytes: float     # normalized outbound bytes
    new_services: float     # normalized count of new listening services
    dst: str = ""           # top external destination if any
    tactic: str = ""


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq: dict[str, int] = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in freq.values())


def extract_features(event: dict, baseline: dict | None = None) -> EventFeatures:
    """Map a raw telemetry dict to normalized features.

    ``baseline`` optionally supplies observed frequencies for rarity
    scoring; without it, unknown binaries get an elevated prior.
    """
    cmd = str(event.get("command", ""))
    proc = str(event.get("process", ""))
    baseline = baseline or {}
    if proc in baseline:
        freq = baseline[proc]
        total = max(baseline.get("__total__", freq), 1)
        rarity = 1.0 - min(freq / total, 1.0)
    else:
        # Unknown binaries get a fixed elevated prior — explainable, and the
        # Policy Kernel still gates any consequential action.
        rarity = 0.8

    return EventFeatures(
        host_id=str(event.get("host_id", "unknown")),
        entropy=min(shannon_entropy(cmd) / 4.5, 1.0),
        rarity=rarity,
        failed_logins=min(float(event.get("failed_logins", 0)) / 5.0, 1.0),
        egress_bytes=min(float(event.get("egress_bytes", 0)) / 1e9, 1.0),
        new_services=min(float(event.get("new_services", 0)) / 5.0, 1.0),
        dst=str(event.get("dst", "")),
        tactic=str(event.get("tactic", "")),
    )
