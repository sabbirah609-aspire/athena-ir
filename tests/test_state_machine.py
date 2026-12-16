"""Tests for the containment state machine mirroring sentinel.tla."""

import pytest

from athena_ir.core.errors import InvariantViolation
from athena_ir.core.state import (
    ContainmentPhase,
    ContainmentStateMachine,
    HostState,
    StateStore,
)


def test_legal_path():
    m = ContainmentStateMachine()
    assert m.fire("evaluate") is ContainmentPhase.EVALUATING
    assert m.fire("contain") is ContainmentPhase.CONTAINED
    assert m.fire("rollback") is ContainmentPhase.ROLLING_BACK
    assert m.fire("finish_rollback") is ContainmentPhase.IDLE


def test_illegal_transition_raises():
    m = ContainmentStateMachine()
    with pytest.raises(InvariantViolation):
        m.fire("contain")  # cannot contain from idle


def test_double_contain_from_contained_raises():
    m = ContainmentStateMachine()
    m.fire("evaluate")
    m.fire("contain")
    with pytest.raises(InvariantViolation):
        m.fire("contain")


def test_clear_from_evaluating():
    m = ContainmentStateMachine()
    m.fire("evaluate")
    assert m.fire("clear") is ContainmentPhase.IDLE


def test_abort_from_evaluating():
    m = ContainmentStateMachine()
    m.fire("evaluate")
    assert m.fire("rollback") is ContainmentPhase.ROLLING_BACK
    assert m.fire("finish_rollback") is ContainmentPhase.IDLE


def test_blast_radius_invariant():
    store = StateStore(blast_radius_limit=2)
    store.contain("a")
    store.contain("b")
    with pytest.raises(InvariantViolation):
        store.contain("c")


def test_release_restores():
    store = StateStore(blast_radius_limit=1)
    store.contain("a")
    store.release("a")
    assert store.get("a").state is HostState.ROLLED_BACK
    store.contain("b")  # slot freed
    assert store.get("b").state is HostState.ISOLATED
