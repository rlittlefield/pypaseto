from datetime import datetime, timedelta, timezone

import pytest

from paseto import PasetoException, _json, _time


# Expected strings are PHP json_encode() output with default flags.
@pytest.mark.parametrize(
    ("value", "php"),
    [
        ({"a": "x/y"}, b'{"a":"x\\/y"}'),
        ({"name": "José"}, b'{"name":"Jos\\u00e9"}'),
        ({"e": "\U0001f600"}, b'{"e":"\\ud83d\\ude00"}'),
        ({"q": 'say "hi"\n'}, b'{"q":"say \\"hi\\"\\n"}'),
        (
            {"n": 7, "t": True, "z": None, "l": [1, "a"]},
            b'{"n":7,"t":true,"z":null,"l":[1,"a"]}',
        ),
        ({"b": 1, "a": 2}, b'{"b":1,"a":2}'),  # insertion order, like PHP arrays
        (
            {"url": "https://x.example/p?q=1"},
            b'{"url":"https:\\/\\/x.example\\/p?q=1"}',
        ),
    ],
)
def test_php_dumps_matches_json_encode(value, php):
    assert _json.php_dumps(value) == php


def test_php_dumps_rejects_unencodable():
    for value in ({"x": float("nan")}, {"x": object()}):
        with pytest.raises(PasetoException):
            _json.php_dumps(value)


@pytest.mark.parametrize(
    ("data", "depth", "keys"),
    [
        (b'"x"', 1, 0),
        (b"{}", 2, 0),
        (b'{"a":1}', 2, 1),
        (b'{"a":{"b":[1,{"c":2}]}}', 5, 3),
        (b'{"a":"{[:]}"}', 2, 1),  # brackets and colons inside strings
        (b'{"a\\":{":1}', 2, 1),  # escaped quote inside a key
        (b'{"a":"\\\\","b":{}}', 3, 2),  # escaped backslash ends the string
    ],
)
def test_measure(data, depth, keys):
    assert _json.measure(data) == (depth, keys)


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("2030-01-02T03:04:05Z", datetime(2030, 1, 2, 3, 4, 5, tzinfo=timezone.utc)),
        (
            "2030-01-02T03:04:05+00:00",
            datetime(2030, 1, 2, 3, 4, 5, tzinfo=timezone.utc),
        ),
        (
            "2030-01-02T03:04:05.5Z",
            datetime(2030, 1, 2, 3, 4, 5, 500000, tzinfo=timezone.utc),
        ),
        (
            "2030-01-02T03:04:05.123456789Z",
            datetime(2030, 1, 2, 3, 4, 5, 123456, tzinfo=timezone.utc),
        ),
        (
            "2030-01-02T03:04:05-05:30",
            datetime(2030, 1, 2, 8, 34, 5, tzinfo=timezone.utc),
        ),
    ],
)
def test_parse_accepts_rfc3339(text, expected):
    assert _time.parse(text) == expected


@pytest.mark.parametrize(
    "text",
    [
        "2030-01-02t03:04:05Z",  # lowercase t
        "2030-01-02T03:04:05z",  # lowercase z
        "2030-01-02 03:04:05Z",  # space separator
        "2030-01-02T03:04:05",  # no offset
        "2030-01-02",
        "2030-01-02T03:04:05+0000",
        "2030-01-02T03:04:05+24:00",
        "2030-13-02T03:04:05Z",
        "2030-01-02T03:04:60Z",  # leap seconds aren't representable
        "٢030-01-02T03:04:05Z",  # non-ASCII digit
        " 2030-01-02T03:04:05Z",
    ],
)
def test_parse_rejects(text):
    with pytest.raises(ValueError):
        _time.parse(text)


def test_format():
    when = datetime(2030, 1, 2, 3, 4, 5, 678, tzinfo=timezone(timedelta(hours=-5)))
    assert _time.format(when) == "2030-01-02T08:04:05+00:00"
    with pytest.raises(ValueError):
        _time.format(datetime(2030, 1, 1))
