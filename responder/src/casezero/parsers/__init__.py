"""Record parsers. Each one recognizes its records by shape, not by file name."""

from casezero.parsers import entra_audit, entra_signin, ual

PARSERS = (ual, entra_signin, entra_audit)

__all__ = ["PARSERS", "entra_audit", "entra_signin", "ual"]
