class PasetoException(Exception):
    """Base class for pypaseto's own exceptions."""


class InvalidVersionException(PasetoException):
    """A token, key or PASERK is for a different protocol version."""


class InvalidPurposeException(PasetoException):
    """A token or key is for the other purpose (``local`` or ``public``)."""


class InvalidTokenException(PasetoException):
    """Not raised by pypaseto; kept so existing imports keep working."""


class PasetoValidationError(PasetoException):
    """A token is authentic, but its claims or footer aren't acceptable."""


class KeyNotFoundException(PasetoException):
    """A KeyRing has no key for the requested (or missing) key ID."""


class RuleViolation(PasetoValidationError):
    """A token's claims or footer failed a validation rule."""


class PasetoTokenExpired(RuleViolation):
    """The token's ``exp`` claim is in the past."""


class PasetoExperimentalWarning(FutureWarning):
    """
    Emitted when an experimental feature (``paseto.experimental``) is used.

    Experimental features are exempt from semantic versioning: they may
    change incompatibly, or be removed, in any release. To acknowledge this
    and silence the warning::

        import warnings
        import paseto

        warnings.filterwarnings("ignore", category=paseto.PasetoExperimentalWarning)
    """
