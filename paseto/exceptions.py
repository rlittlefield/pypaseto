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


class PasetoTokenExpired(PasetoValidationError):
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
