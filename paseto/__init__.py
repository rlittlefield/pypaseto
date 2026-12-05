from importlib.metadata import PackageNotFoundError, version

from paseto.exceptions import (
    InvalidPurposeException,
    InvalidTokenException,
    InvalidVersionException,
    PasetoException,
    PasetoExperimentalWarning,
    PasetoTokenExpired,
    PasetoValidationError,
)
from paseto.paseto import create, parse

try:
    __version__ = version("paseto")
except PackageNotFoundError:  # pragma: no cover - running from a source tree
    __version__ = "0.0.0"

__all__ = [
    "InvalidPurposeException",
    "InvalidTokenException",
    "InvalidVersionException",
    "PasetoException",
    "PasetoExperimentalWarning",
    "PasetoTokenExpired",
    "PasetoValidationError",
    "__version__",
    "create",
    "parse",
]
