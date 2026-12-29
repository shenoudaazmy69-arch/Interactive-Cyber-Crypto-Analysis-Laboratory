"""Domain errors for the Information Hiding (steganography) subsystem."""


class StegoError(ValueError):
    """Base error for all steganography failures (maps to HTTP 400)."""


class UnsupportedCoverError(StegoError):
    """Raised when no suitable carrier supports the given cover file."""


class CapacityError(StegoError):
    """Raised when the payload does not fit inside the cover file."""


class NoHiddenDataError(StegoError):
    """Raised when extraction finds no valid hidden payload."""


class StegoAuthError(StegoError):
    """Raised when the password is wrong or the hidden payload was tampered with."""
