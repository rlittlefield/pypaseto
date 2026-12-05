class PasetoException(Exception):
    pass


class InvalidVersionException(PasetoException):
    pass


class InvalidPurposeException(PasetoException):
    pass


class InvalidTokenException(PasetoException):
    pass


class PasetoValidationError(PasetoException):
    pass


class KeyNotFoundException(PasetoException):
    """A KeyRing has no key for the requested (or missing) key ID."""


class RuleViolation(PasetoValidationError):
    """A token's claims or footer failed a validation rule."""


class PasetoTokenExpired(RuleViolation):
    pass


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
