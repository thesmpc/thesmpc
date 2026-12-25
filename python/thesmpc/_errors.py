"""The errors of this package."""

from __future__ import annotations


class ThesmpcError(Exception):
    """The base of every error of this package."""


class ConfigurationError(ThesmpcError):
    """Something on this machine or in a local file does not permit safe use."""


class ConnectionFailedError(ThesmpcError):
    """No complete answer arrived. The coordinator may still have processed the request."""


class VerificationError(ThesmpcError):
    """The coordinator sent a value that the pinned keys do not prove."""


class ApiError(ThesmpcError):
    """The coordinator rejected a request. The named participants are its claim, not a proof."""

    def __init__(
        self,
        status: int,
        code: str,
        *,
        session_id: str | None = None,
        offending_participant: int | None = None,
        disputed_participants: tuple[int, ...] = (),
        token_consumed: bool = False,
    ) -> None:
        super().__init__(f"{code} (HTTP {status})")
        self.status, self.code, self.session_id = status, code, session_id
        self.offending_participant = offending_participant
        self.disputed_participants = disputed_participants
        self.token_consumed = token_consumed
