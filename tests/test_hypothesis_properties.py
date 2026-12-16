"""Property-based tests (Hypothesis) — the executable shadow of the proofs.

These properties must hold for *any* inputs, mirroring the verified
invariants in formal/. If a mutation to the trusted core breaks one,
the CI mutation-check job fails.
"""

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from athena_ir.core.errors import InvariantViolation
from athena_ir.core.policy import ActionRequest, PolicyKernel
from athena_ir.core.state import StateStore
from athena_ir.ir.containment import ContainmentEngine
from athena_ir.ir.evidence import EvidenceChain
from athena_ir.verify.trace_checker import check_trace

hostnames = st.text(
    alphabet=st.characters(min_codepoint=97, max_codepoint=122), min_size=1, max_size=12
)

req_strategy = st.builds(
    ActionRequest,
    action_type=st.sampled_from(
        ["isolate_host", "collect_triage", "kill_process", "block_ip", "wipe_host"]
    ),
    target=hostnames,
    confidence=st.floats(min_value=0.0, max_value=1.0),
    rationale=st.text(max_size=50),
    rollback_plan=st.one_of(st.none(), st.text(max_size=50)),
)


@given(st.lists(req_strategy, max_size=8), st.integers(min_value=1, max_value=4))
@settings(max_examples=200, suppress_health_check=list(HealthCheck))
def test_kernel_determinism(reqs, limit):
    """P-de: same request + same state ⇒ same decision (auditability)."""
    store_a, store_b = StateStore(limit), StateStore(limit)
    k_a, k_b = PolicyKernel(store_a), PolicyKernel(store_b)
    for ra, rb in zip(reqs, reqs, strict=False):
        da = k_a.evaluate(ra)
        db = k_b.evaluate(rb)
        assert da.allowed == db.allowed
        assert da.reason == db.reason


@given(
    st.lists(hostnames, min_size=1, max_size=10, unique=True),
    st.integers(min_value=1, max_value=5),
)
@settings(max_examples=200, suppress_health_check=list(HealthCheck))
def test_blast_radius_never_exceeded(hosts, limit):
    """V1: no sequence of containments can exceed the limit (Quarantine.dfy)."""
    store = StateStore(blast_radius_limit=limit)
    contained = 0
    for h in hosts:
        if contained < limit:
            store.contain(h)
            contained += 1
        else:
            with pytest.raises(InvariantViolation):
                store.contain(h)
    assert len(store.contained_hosts()) <= limit


@given(
    st.lists(hostnames, min_size=1, max_size=6, unique=True),
    st.integers(min_value=1, max_value=5),
)
@settings(max_examples=100, suppress_health_check=list(HealthCheck))
def test_rollback_restores_state(hosts, limit):
    """P4: after executing + rolling back, no host stays isolated."""
    from athena_ir.integrations.base import MockEDR

    store = StateStore(blast_radius_limit=limit)
    eng = ContainmentEngine(store, MockEDR())
    executed = []
    for h in hosts[:limit]:
        rec = eng.execute(
            ActionRequest(
                action_type="isolate_host",
                target=h,
                confidence=0.9,
                rationale="prop test",
                rollback_plan=f"release {h}",
            )
        )
        executed.append(rec)
    for rec in executed:
        eng.rollback(rec)
    assert store.contained_hosts() == []


@given(st.integers(min_value=0, max_value=50))
@settings(max_examples=100)
def test_evidence_chain_integrity(n):
    """V4: an append-only hash chain verifies regardless of length."""
    chain = EvidenceChain()
    for i in range(n):
        chain.record(action="collect_triage", target=f"h{i}", rationale="x", allowed=True)
    assert chain.verify()
    if n > 0:
        chain.certificates[0].target = "tampered"
        assert not chain.verify()


def test_trace_checker_catches_blast_radius_breach():
    trace = [
        {"stage": "policy", "action": "isolate_host", "target": f"h{i}", "allowed": True}
        for i in range(4)
    ]
    violations = check_trace(trace, max_blast_radius=3)
    assert any("blast radius" in v for v in violations)


def test_trace_checker_clean_trace():
    trace = [
        {"stage": "policy", "action": "isolate_host", "target": "h1", "allowed": True},
        {"stage": "execute", "result": {"success": True}},
    ]
    assert check_trace(trace, max_blast_radius=3) == []
