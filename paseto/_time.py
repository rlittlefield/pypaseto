"""RFC 3339 timestamps for the registered DateTime claims (exp, nbf, iat)."""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone

# PASETO requires RFC 3339 section 5.6 with an uppercase "T" and "Z".
# Fractional seconds of any length are accepted (Python 3.10's
# fromisoformat only takes 3 or 6 digits, so this is parsed by hand).
_RFC3339 = re.compile(
    r"(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?"
    r"(?:(Z)|([+-])(\d{2}):(\d{2}))",
    re.ASCII,
)


def now() -> datetime:
    return datetime.now(timezone.utc)


def parse(value: str) -> datetime:
    """Parse a PASETO DateTime claim. Raises ValueError if it's malformed."""
    match = _RFC3339.fullmatch(value)
    if match is None:
        raise ValueError(f"not an RFC 3339 timestamp: {value!r}")
    year, month, day, hour, minute, second = (
        int(g) for g in match.group(1, 2, 3, 4, 5, 6)
    )
    micro = int(((match.group(7) or "") + "000000")[:6])
    if match.group(8):
        tz = timezone.utc
    else:
        hours, minutes = int(match.group(10)), int(match.group(11))
        if hours > 23 or minutes > 59:
            raise ValueError(f"invalid UTC offset in {value!r}")
        offset = timedelta(hours=hours, minutes=minutes)
        tz = timezone(offset if match.group(9) == "+" else -offset)
    return datetime(year, month, day, hour, minute, second, micro, tzinfo=tz)


def format(when: datetime) -> str:
    """
    Format as ``YYYY-MM-DDTHH:MM:SS+00:00``: UTC, no fractional seconds. This
    is exactly what PHP's ``DateTime::ATOM`` (used by paragonie/paseto)
    produces.
    """
    if when.tzinfo is None or when.utcoffset() is None:
        raise ValueError("datetime must be timezone-aware (e.g. tzinfo=timezone.utc)")
    return when.astimezone(timezone.utc).replace(microsecond=0).isoformat()


def check_aware(when: datetime, name: str) -> datetime:
    if when.tzinfo is None or when.utcoffset() is None:
        raise ValueError(f"{name} must be a timezone-aware datetime")
    return when
