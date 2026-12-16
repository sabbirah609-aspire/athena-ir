"""Unit tests for the deterministic Policy Kernel."""

import pytest

from athena_ir.core.errors import PolicyViolation
from athena_ir.core.policy import ActionRequest, PolicyKernel
from athena_ir.core.state import StateStore


@pytest.fixture
def kernel():
    return PolicyKernel(StateStore(blast_radius_limit=3))


def make_req(**kw):
    base = {
        "action_type": "isolate_host",
        "target": "host-1",
        "confidence": 0.95,
        "rationale": "test",
        "rollback_plan": "release host-1",
    }
    base.update(kw)
    return ActionRequest(**base)


def test_disallowed_action_rejected(kernel):
    d = kernel.evaluate(make_req(action_type="wipe_host"))
    assert not d.allowed


def test_low_confidence_rejected(kernel):
    d = kernel.evaluate(make_req(confidence=0.3))
    assert not d.allowed


def test_missing_rollback_plan_rejected(kernel):
    d = kernel.evaluate(make_req(rollback_plan=None))
    assert not d.allowed


def test_protected_host_rejected():
    store = StateStore()
    kernel = PolicyKernel(store)
    kernel.policy["protected_hosts"] = ["host-critical"]
    d = kernel.evaluate(make_req(target="host-critical"))
    assert not d.allowed


def test_blast_radius_exceeded_rejected(kernel):
    for i in range(3):
        req = make_req(target=f"host-{i}")
        assert kernel.evaluate(req).allowed
        store_req = kernel.evaluate(req)
        kernel.store.contain(req.target) if store_req.allowed else None
    d = kernel.evaluate(make_req(target="host-4"))
    assert not d.allowed


def test_human_approval_flag():
    store = StateStore()
    kernel = PolicyKernel(store)
    kernel.policy["human_approval_for"] = ["kill_process"]
    d = kernel.evaluate(make_req(action_type="kill_process", rollback_plan="restart"))
    assert d.allowed and d.requires_human_approval


def test_evaluate_or_raise(kernel):
    with pytest.raises(PolicyViolation):
        kernel.evaluate_or_raise(make_req(action_type="nonsense"))
