"""Record parsers. Each one recognizes its records by shape, not by file name."""

from casezero.parsers import entra_audit, entra_signin, hayabusa, ual

PARSERS = (ual, entra_signin, entra_audit, hayabusa)

__all__ = ["PARSERS", "entra_audit", "entra_signin", "hayabusa", "ual"]
