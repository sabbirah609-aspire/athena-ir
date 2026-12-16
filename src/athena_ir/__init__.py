"""ATHENA-IR: AI-driven autonomous threat hunting & incident response.

The package is split into two trust domains:

- UNTRUSTED/advisory: ``hunting`` (LLM-driven hypothesis generation),
  ``detection`` (ML scoring). Output is always *proposals*.
- TRUSTED/verified: ``core.policy`` (deterministic admissibility kernel),
  ``ir.containment`` (state machine mirroring formal/sentinel.tla),
  ``verify`` (runtime invariant monitor mirroring the Dafny proofs).

Proposals cross the trust boundary only through the Policy Kernel.
"""

__version__ = "0.1.0"

__all__ = ["__version__"]
