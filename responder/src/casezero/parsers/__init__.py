"""Record parsers. Each one recognizes its records by shape, not by file name."""

from casezero.parsers import entra_audit, entra_signin, hayabusa, message_trace, ual

PARSERS = (ual, entra_signin, entra_audit, hayabusa, message_trace)

__all__ = ["PARSERS", "entra_audit", "entra_signin", "hayabusa", "message_trace", "ual"]
