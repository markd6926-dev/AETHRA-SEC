"""Exception hierarchy for AETHRA-SEC."""
from __future__ import annotations


class AethraError(Exception):
    """Base class for every error raised by the platform."""

    def __init__(self, message: str, *, detail: str = "", hint: str = ""):
        super().__init__(message)
        self.message = message
        self.detail = detail
        self.hint = hint

    def user_message(self) -> str:
        parts = [self.message]
        if self.detail:
            parts.append(self.detail)
        if self.hint:
            parts.append(f"Hint: {self.hint}")
        return "\n".join(parts)


# --------------------------------------------------------------- database --
class DatabaseError(AethraError):
    pass


class ConnectionFailed(DatabaseError):
    pass


class SchemaError(DatabaseError):
    pass


class RecordNotFound(DatabaseError):
    pass


class DuplicateRecord(DatabaseError):
    pass


# ------------------------------------------------------------------- auth --
class AuthError(AethraError):
    pass


class InvalidCredentials(AuthError):
    pass


class AccountLocked(AuthError):
    pass


class AccountDisabled(AuthError):
    pass


class SessionExpired(AuthError):
    pass


class PermissionDenied(AuthError):
    pass


class WeakPassword(AuthError):
    pass


# ----------------------------------------------------------- integrations --
class IntegrationError(AethraError):
    pass


class ToolUnavailable(IntegrationError):
    """The external binary (nmap, tshark, snort) could not be located."""


class ScanError(IntegrationError):
    pass


class CaptureError(IntegrationError):
    pass


class DetectionError(IntegrationError):
    pass


class PrivilegeError(IntegrationError):
    """Operation needs Administrator / root and does not have it."""


# --------------------------------------------------------------- services --
class ValidationError(AethraError):
    pass


class ReportError(AethraError):
    pass


class ConfigError(AethraError):
    pass
