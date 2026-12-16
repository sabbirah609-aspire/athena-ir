"""Error hierarchy. ``InvariantViolation`` must never be caught-and-ignored:
it signals a bug in the trusted core or an attacker tampering with state."""


class AthenaError(Exception):
    """Base class for all ATHENA-IR errors."""


class PolicyViolation(AthenaError):
    """An action request failed policy admissibility."""


class InvariantViolation(AthenaError):
    """A formally verified invariant was violated at runtime."""


class IntegrationError(AthenaError):
    """A downstream integration (EDR/SIEM/ITSM) failed."""
