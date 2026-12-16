"""Integration contracts + in-memory mock implementations.

Mock clients record calls so tests (and the demo) can assert exactly
what the system would have done against a real EDR.
"""

from __future__ import annotations

from typing import Protocol

import structlog

log = structlog.get_logger()


class EDRClient(Protocol):
    def isolate_host(self, host_id: str) -> None: ...
    def release_host(self, host_id: str) -> None: ...
    def kill_process(self, host_id: str, pid: int) -> None: ...
    def snapshot_host(self, host_id: str) -> None: ...


class SIEMClient(Protocol):
    def emit(self, event_type: str, payload: dict) -> None: ...


class TicketingClient(Protocol):
    def open_ticket(self, title: str, body: str) -> str: ...


class MockEDR:
    def __init__(self) -> None:
        self.isolated: list[str] = []
        self.released: list[str] = []
        self.killed: list[tuple[str, int]] = []
        self.snapshots: list[str] = []

    def isolate_host(self, host_id: str) -> None:
        self.isolated.append(host_id)

    def release_host(self, host_id: str) -> None:
        self.released.append(host_id)

    def kill_process(self, host_id: str, pid: int) -> None:
        self.killed.append((host_id, pid))

    def snapshot_host(self, host_id: str) -> None:
        self.snapshots.append(host_id)


class MockSIEM:
    def __init__(self) -> None:
        self.events: list[tuple[str, dict]] = []

    def emit(self, event_type: str, payload: dict) -> None:
        self.events.append((event_type, payload))


class MockTicketing:
    def __init__(self) -> None:
        self.tickets: list[tuple[str, str]] = []

    def open_ticket(self, title: str, body: str) -> str:
        self.tickets.append((title, body))
        return f"TKT-{len(self.tickets):04d}"
