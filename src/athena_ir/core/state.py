"""Deterministic host/containment state store.

Mirrors the state machine in ``formal/sentinel.tla``: transitions are
total (every state accepts every relevant event or raises), which the
TLC model check guarantees is deadlock-free.
"""

from __future__ import annotations

import enum
import threading
import time
from dataclasses import dataclass, field

from athena_ir.core.errors import InvariantViolation


class HostState(enum.StrEnum):
    HEALTHY = "healthy"
    SUSPECT = "suspect"        # under investigation, no action taken
    ISOLATED = "isolated"      # network contained
    REMEDIATED = "remediated"  # cleaned and returned
    ROLLED_BACK = "rolled_back"


class ContainmentPhase(enum.StrEnum):
    IDLE = "idle"
    EVALUATING = "evaluating"
    CONTAINED = "contained"
    ROLLING_BACK = "rolling_back"


# Allowed transitions of the containment state machine.
# This table is the executable counterpart of the TLA+ "Next" relation.
_TRANSITIONS: dict[tuple[ContainmentPhase, str], ContainmentPhase] = {
    (ContainmentPhase.IDLE, "evaluate"): ContainmentPhase.EVALUATING,
    (ContainmentPhase.EVALUATING, "contain"): ContainmentPhase.CONTAINED,
    (ContainmentPhase.EVALUATING, "clear"): ContainmentPhase.IDLE,
    (ContainmentPhase.EVALUATING, "rollback"): ContainmentPhase.ROLLING_BACK,
    (ContainmentPhase.CONTAINED, "rollback"): ContainmentPhase.ROLLING_BACK,
    (ContainmentPhase.CONTAINED, "confirm"): ContainmentPhase.IDLE,
    (ContainmentPhase.ROLLING_BACK, "finish_rollback"): ContainmentPhase.IDLE,
}


@dataclass
class HostRecord:
    host_id: str
    state: HostState = HostState.HEALTHY
    phase: ContainmentPhase = ContainmentPhase.IDLE
    tags: frozenset[str] = frozenset()
    contained_at: float | None = None
    history: list[tuple[float, ContainmentPhase]] = field(default_factory=list)


class ContainmentStateMachine:
    """The state machine proven deadlock-free and terminating in sentinel.tla.

    Raises ``InvariantViolation`` on any transition not present in the
    TLC-checked transition table — i.e. illegal states are unrepresentable.
    """

    def __init__(self) -> None:
        self._phase = ContainmentPhase.IDLE
        self._lock = threading.Lock()

    @property
    def phase(self) -> ContainmentPhase:
        return self._phase

    def fire(self, event: str) -> ContainmentPhase:
        with self._lock:
            key = (self._phase, event)
            if key not in _TRANSITIONS:
                raise InvariantViolation(
                    f"illegal transition: {self._phase.value} --{event}--> ?"
                )
            self._phase = _TRANSITIONS[key]
            return self._phase


class StateStore:
    """Thread-safe registry of host records.

    Invariant V1 (checked here, proven in Quarantine.dfy):
    the number of simultaneously contained hosts never exceeds the
    configured blast-radius bound.
    """

    def __init__(self, blast_radius_limit: int = 3) -> None:
        if blast_radius_limit < 1:
            raise ValueError("blast_radius_limit must be >= 1")
        self.blast_radius_limit = blast_radius_limit
        self._hosts: dict[str, HostRecord] = {}
        self._lock = threading.Lock()

    def _record(self, host_id: str) -> HostRecord:
        return self._hosts.setdefault(host_id, HostRecord(host_id=host_id))

    def mark_suspect(self, host_id: str) -> HostRecord:
        with self._lock:
            rec = self._record(host_id)
            if rec.state is HostState.HEALTHY:
                rec.state = HostState.SUSPECT
            return rec

    def mark_remediated(self, host_id: str) -> HostRecord:
        with self._lock:
            rec = self._record(host_id)
            rec.state = HostState.REMEDIATED
            return rec

    def contain(self, host_id: str) -> HostRecord:
        """Isolate a host, enforcing the blast-radius invariant."""
        with self._lock:
            contained = sum(
                1 for r in self._hosts.values() if r.state is HostState.ISOLATED
            )
            if contained >= self.blast_radius_limit:
                raise InvariantViolation(
                    "blast radius limit reached "
                    f"({contained}/{self.blast_radius_limit}); "
                    "refusing to contain more hosts"
                )
            rec = self._record(host_id)
            rec.state = HostState.ISOLATED
            rec.contained_at = time.time()
            return rec

    def release(self, host_id: str, *, rolled_back: bool = True) -> HostRecord:
        with self._lock:
            rec = self._record(host_id)
            if rec.state is HostState.ISOLATED:
                rec.state = HostState.ROLLED_BACK if rolled_back else HostState.HEALTHY
            return rec

    def get(self, host_id: str) -> HostRecord:
        with self._lock:
            return self._record(host_id)

    def contained_hosts(self) -> list[str]:
        with self._lock:
            return [h for h, r in self._hosts.items() if r.state is HostState.ISOLATED]
