"""Tests for the containment engine and rollback."""

import pytest

from athena_ir.core.errors import InvariantViolation
from athena_ir.core.policy import ActionRequest
from athena_ir.core.state import StateStore
from athena_ir.integrations.base import MockEDR
from athena_ir.ir.containment import ContainmentEngine


def make_req(target="h1"):
    return ActionRequest(
        action_type="isolate_host",
        target=target,
        confidence=0.9,
        rationale="ransomware",
        rollback_plan=f"release {target}",
    )


def test_isolate_and_rollback():
    store = StateStore()
    edr = MockEDR()
    eng = ContainmentEngine(store, edr)
    rec = eng.execute(make_req())
    assert rec.success and edr.isolated == ["h1"]
    assert rec.rollback is not None
    eng.rollback(rec)
    assert "h1" in edr.released


def test_blast_radius_enforced_at_execution():
    store = StateStore(blast_radius_limit=1)
    edr = MockEDR()
    eng = ContainmentEngine(store, edr)
    eng.execute(make_req("h1"))
    with pytest.raises(InvariantViolation):
        eng.execute(make_req("h2"))


def test_snapshot_action():
    store = StateStore()
    edr = MockEDR()
    eng = ContainmentEngine(store, edr)
    req = ActionRequest(
        action_type="snapshot_host", target="h1", confidence=0.8, rationale="forensics"
    )
    eng.execute(req)
    assert edr.snapshots == ["h1"]
