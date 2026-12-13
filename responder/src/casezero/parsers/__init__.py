"""Record parsers. Each one recognizes its records by shape, not by file name."""

from casezero.parsers import entra_audit, entra_signin, google, hayabusa, mailbox_state, message_trace, okta, ual

PARSERS = (ual, entra_signin, entra_audit, hayabusa, message_trace, mailbox_state, google, okta)

__all__ = ["PARSERS", "entra_audit", "entra_signin", "google", "hayabusa", "mailbox_state", "message_trace", "okta", "ual"]
