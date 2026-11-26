"""Errors raised by seal.crypto. Every message is safe to show to the user and
never contains the password, keyfile contents or key."""

from __future__ import annotations

AUTH_FAILED_MESSAGE = "Wrong password, or the file is damaged or has been modified."
AUTH_FAILED_KEYFILE_MESSAGE = (
    "Wrong password or keyfile, or the file is damaged or has been modified."
)
CANCELLED_MESSAGE = "Cancelled. No file was written."


class SealError(Exception):
    """Base class for expected, user-presentable failures."""


class NotASealFileError(SealError):
    pass


class UnsupportedVersionError(SealError):
    pass


class InvalidHeaderError(SealError):
    pass


class AuthenticationError(SealError):
    """Wrong password or keyfile, or the file was damaged, modified or truncated."""


class WeakPasswordError(SealError):
    pass


class KeyfileError(SealError):
    """The keyfile is missing, unreadable or empty."""


class CancelledError(SealError):
    """The user cancelled; no output was written."""
