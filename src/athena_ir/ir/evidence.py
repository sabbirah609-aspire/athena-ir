"""Append-only evidence/audit chain.

Every admitted action produces a certificate with a hash chained to the
previous certificate (hash chain), so tampering with history is detectable.
This is the runtime counterpart of the auditability requirement; its
integrity properties are exercised by Hypothesis property tests.
"""

from __future__ import annotations

import hashlib
import itertools
import time
from dataclasses import dataclass, field

_ids = itertools.count(1)


def _hash(data: str) -> str:
    return hashlib.sha256(data.encode()).hexdigest()


@dataclass
class EvidenceCertificate:
    id: str
    action: str
    target: str
    rationale: str
    allowed: bool
    timestamp: float = field(default_factory=time.time)
    prev_hash: str = ""
    hash: str = ""

    def seal(self) -> None:
        payload = f"{self.id}|{self.action}|{self.target}|{self.timestamp}|{self.prev_hash}"
        self.hash = _hash(payload)


class EvidenceChain:
    def __init__(self) -> None:
        self.certificates: list[EvidenceCertificate] = []
        self._head = ""

    def record(
        self, *, action: str, target: str, rationale: str, allowed: bool
    ) -> EvidenceCertificate:
        cert = EvidenceCertificate(
            id=f"E{next(_ids):05d}",
            action=action,
            target=target,
            rationale=rationale,
            allowed=allowed,
            prev_hash=self._head,
        )
        cert.seal()
        self._head = cert.hash
        self.certificates.append(cert)
        return cert

    def verify(self) -> bool:
        """Recompute the chain; False if any certificate was altered."""
        prev = ""
        for cert in self.certificates:
            if cert.prev_hash != prev:
                return False
            payload = f"{cert.id}|{cert.action}|{cert.target}|{cert.timestamp}|{cert.prev_hash}"
            if _hash(payload) != cert.hash:
                return False
            prev = cert.hash
        return True
