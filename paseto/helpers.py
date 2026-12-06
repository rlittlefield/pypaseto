from __future__ import annotations

import base64
import binascii
import hmac
import os
import struct
import sys
import warnings

from .exceptions import PasetoException

_PACKAGE_DIR = os.path.dirname(os.path.abspath(__file__)) + os.sep


def _is_import_machinery(filename: str) -> bool:
    # same test warnings.warn uses to skip importlib frames when counting
    return "importlib" in filename and "_bootstrap" in filename


def _is_internal_frame(filename: str) -> bool:
    return _is_import_machinery(filename) or os.path.abspath(filename).startswith(
        _PACKAGE_DIR
    )


def warn_at_caller(message: str, category: type[Warning]) -> None:
    """
    Emit a warning attributed to the first stack frame outside the paseto
    package (and outside the import machinery), so users see their own line,
    whether they called a protocol directly, went through create/parse, or
    imported an experimental module.
    """
    stacklevel = 2
    frame = sys._getframe(1)
    while frame.f_back is not None and _is_internal_frame(frame.f_code.co_filename):
        frame = frame.f_back
        # warnings.warn already skips import machinery frames in stacklevel
        if not _is_import_machinery(frame.f_code.co_filename):
            stacklevel += 1
    warnings.warn(message, category, stacklevel=stacklevel)


def pre_auth_encode(*parts: bytes) -> bytes:
    """PASETO Pre-Authentication Encoding (PAE)."""
    accumulator = struct.pack("<Q", len(parts))
    for part in parts:
        accumulator += struct.pack("<Q", len(part))
        accumulator += part
    return accumulator


def b64encode(data: bytes) -> bytes:
    """Unpadded base64url encoding."""
    return base64.urlsafe_b64encode(data).rstrip(b"=")


def b64decode(data: bytes | str) -> bytes:
    """
    Strict, canonical, unpadded base64url decoding.

    PASETO requires rejecting padding, characters outside the base64url
    alphabet, and non-canonical encodings (non-zero trailing bits). Accepting
    them would let an attacker produce many distinct token strings that all
    decode to the same authenticated token.
    """
    if isinstance(data, str):
        data = data.encode()
    try:
        decoded = base64.b64decode(
            data + b"=" * (-len(data) % 4), altchars=b"-_", validate=True
        )
    except (binascii.Error, ValueError) as e:
        raise PasetoException("Invalid encoding detected") from e
    if b64encode(decoded) != data:
        raise PasetoException("Invalid encoding detected")
    return decoded


class PasetoMessage:
    """A token split into its header, decoded payload and decoded footer."""

    def __init__(self, header: bytes, payload: bytes, footer: bytes = b"") -> None:
        self.header = header
        self.payload = payload
        self.footer = footer

    @classmethod
    def from_string(cls, tainted: str | bytes) -> PasetoMessage:
        """Split a token. Nothing is authenticated."""
        if isinstance(tainted, str):
            tainted = tainted.encode()
        pieces = tainted.split(b".")
        count = len(pieces)
        if count < 3 or count > 4:
            raise PasetoException("Truncated or invalid token")

        header = b".".join(pieces[:2]) + b"."
        payload = b64decode(pieces[2])
        footer = b64decode(pieces[3]) if count > 3 else b""
        return cls(header, payload, footer)

    def __bytes__(self) -> bytes:
        message = self.header + b64encode(self.payload)
        if not self.footer:
            return message
        return message + b"." + b64encode(self.footer)

    def __str__(self) -> str:
        return bytes(self).decode()


def _extract_footer_unsafe(token: bytes | str) -> bytes:
    """
    Gets the footer out of a token. Useful if you need to use the footer to
    determine which key to load up, for example. This is performed on the
    UNVALIDATED FOOTER. So you shouldn't use this in place of actually
    validating the token afterwards:

        token = '...'
        footer = paseto.extract_footer_unvalidated(token)
        # json decode manually here if you need to
        key_id = json.loads(footer)['key_id']
        key = key_system.get_key_by_id(key_id) # fetch the key here
        parsed = paseto.parse(
            key=key,
            purpose='local',
            token=token,
        )

    If for some reason you are putting claims in the footer, do not use this!
    You still need to call "parse" so the signature can be verified.

    You should also never use this function to get the key itself out of the
    footer. Even if the key is the public key, you should NEVER load a key
    out of the footer through this function. It is only suitable to read a
    key-id from the footer, and to then perform a lookup to find the right key.
    """
    if isinstance(token, str):
        token = token.encode()
    parts = token.split(b".")
    if len(parts) > 3:
        return b64decode(parts[-1])
    return b""


def remove_footer(token: bytes) -> bytes:
    """The token without its footer, if it has one."""
    parts = token.split(b".")
    if len(parts) > 3:
        return b".".join(parts[:-1])
    return token


def validate_and_remove_footer(payload: bytes, footer: bytes = b"") -> bytes:
    """Remove ``footer`` from a token, raising if the token's footer differs."""
    if not footer:
        return payload
    encoded_footer = b64encode(footer)
    footer_len = len(encoded_footer)
    trailing = payload[-footer_len - 1 :]
    if not hmac.compare_digest(b"." + encoded_footer, trailing):
        raise PasetoException("Invalid message footer")
    return payload[: -footer_len - 1]


def split_footer(token: bytes, footer: bytes | None) -> tuple[bytes, bytes]:
    """
    Separate a token from its footer. If an expected footer is given it must
    match the token's footer (constant time); otherwise the token's own
    footer is used. Returns (token_without_footer, footer).
    """
    if footer is None:
        return remove_footer(token), _extract_footer_unsafe(token)
    return remove_footer(validate_and_remove_footer(token, footer)), footer
