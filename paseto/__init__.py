from importlib.metadata import PackageNotFoundError, version

from paseto import paserk
from paseto.builder import Builder
from paseto.exceptions import (
    InvalidPurposeException,
    InvalidTokenException,
    InvalidVersionException,
    KeyNotFoundException,
    PasetoException,
    PasetoExperimentalWarning,
    PasetoTokenExpired,
    PasetoValidationError,
    RuleViolation,
)
from paseto.keyring import KeyRing
from paseto.parser import Parser
from paseto.paseto import create, parse
from paseto.token import Token

try:
    __version__ = version("paseto")
except PackageNotFoundError:  # pragma: no cover - running from a source tree
    __version__ = "0.0.0"

__all__ = [
    "Builder",
    "InvalidPurposeException",
    "InvalidTokenException",
    "InvalidVersionException",
    "KeyNotFoundException",
    "KeyRing",
    "Parser",
    "PasetoException",
    "PasetoExperimentalWarning",
    "PasetoTokenExpired",
    "PasetoValidationError",
    "RuleViolation",
    "Token",
    "__version__",
    "create",
    "parse",
    "paserk",
]
