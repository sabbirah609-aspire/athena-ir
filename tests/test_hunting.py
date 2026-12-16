"""Tests for hunting engine, anomaly scorer, and agent cycle."""

from athena_ir.core.state import StateStore
from athena_ir.detection.anomaly import AnomalyScorer
from athena_ir.detection.features import shannon_entropy
from athena_ir.hunting.engine import HuntingEngine


def test_entropy_properties():
    assert shannon_entropy("") == 0.0
    assert abs(shannon_entropy("aabb") - 1.0) < 1e-9
    # repeated single char → 0 entropy
    assert shannon_entropy("aaaa") == 0.0


def test_scorer_high_risk_ransomware():
    scorer = AnomalyScorer()
    out = scorer.score(
        {
            "host_id": "h1",
            "process": "unknown_dropper.bin",
            "command": "vssadmin delete shadows /all /quiet",
            "failed_logins": 10,
            "egress_bytes": 1e9,
            "new_services": 5,
        }
    )
    assert out["risk_score"] >= scorer.threshold
    assert out["tactic"] in {"ransomware", "exfiltration"}


def test_scorer_benign_low():
    scorer = AnomalyScorer()
    out = scorer.score(
        {
            "host_id": "h2",
            "process": "systemd",
            "command": "systemctl restart nginx",
            "failed_logins": 0,
            "egress_bytes": 0,
            "new_services": 0,
        }
    )
    assert out["risk_score"] < scorer.threshold


def test_engine_produces_hypotheses_for_ransomware():
    engine = HuntingEngine()
    engine.ingest(
        {
            "host_id": "h1",
            "process": "dropper",
            "command": "vssadmin delete shadows /all /quiet",
            "failed_logins": 10,
            "egress_bytes": 1e9,
            "new_services": 5,
            "tactic": "ransomware",
        }
    )
    hyps = engine.hypothesize()
    assert len(hyps) == 1
    assert hyps[0].confidence >= 0.7
    assert any(p["action_type"] == "isolate_host" for p in hyps[0].proposed_actions)


def test_engine_empty():
    assert HuntingEngine().hypothesize() == []


def test_agent_full_cycle():
    from athena_ir.core.agent import AthenaAgent
    from athena_ir.core.policy import PolicyKernel
    from athena_ir.integrations.base import MockEDR, MockSIEM, MockTicketing
    from athena_ir.ir.containment import ContainmentEngine
    from athena_ir.ir.evidence import EvidenceChain
    from athena_ir.ir.responder import Responder
    from athena_ir.verify.monitor import InvariantMonitor

    store = StateStore()
    edr, siem, tickets = MockEDR(), MockSIEM(), MockTicketing()
    evidence = EvidenceChain()
    containment = ContainmentEngine(store, edr)
    responder = Responder(store, containment, edr, siem, tickets, evidence)
    monitor = InvariantMonitor(store, containment, evidence)
    agent = AthenaAgent(store, PolicyKernel(store), HuntingEngine(), responder, monitor)

    trace = agent.run_cycle(
        [
            {
                "host_id": "h1",
                "process": "mimikatz.exe",
                "command": "mimikatz sekurlsa::logonpasswords",
                "failed_logins": 10,
                "egress_bytes": 1e9,
                "new_services": 5,
                "tactic": "ransomware",
            }
        ]
    )
    assert any(e.get("stage") == "execute" for e in trace)
    assert edr.isolated == ["h1"]
    assert evidence.verify()
