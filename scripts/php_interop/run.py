"""
Cross-check pypaseto against paragonie/paseto, the PHP reference
implementation. Not run in CI: it needs Docker and network access.

    uv run python scripts/php_interop/run.py

It runs paragonie/paseto in the official ``composer`` Docker image:
1. PHP parses v3/v4 local/public tokens made by pypaseto's Builder;
2. pypaseto's Parser parses tokens made by PHP's Builder.

The inputs deliberately include ``/`` and non-ASCII text in the implicit
assertions and footer: PHP's json_encode() escapes both, so implicit
assertions only match if pypaseto encodes JSON byte-for-byte like PHP.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from Cryptodome.PublicKey import ECC

from paseto import Builder, Parser
from paseto.keys.asymmetric_key import AsymmetricPublicKey, AsymmetricSecretKey
from paseto.keys.symmetric_key import SymmetricKey
from paseto.protocols.v3 import ProtocolVersion3
from paseto.protocols.v4 import ProtocolVersion4
from paseto.rules import IssuedBy, ValidAt

PHP_PACKAGE = "paragonie/paseto:^3.5"
COMPOSER_IMAGE = "composer:2"
HERE = Path(__file__).resolve().parent

IMPLICIT = {"tenant": "acme/eu", "name": "José", "n": 7}
FOOTER = {"kid": "key/2026", "note": "ünïcode"}
CLAIMS = {
    "iss": "https://issuer.example/",
    "iat": "2020-01-01T00:00:00+00:00",
    "nbf": "2020-01-01T00:00:00+00:00",
    "exp": "2099-01-01T00:00:00+00:00",
    "path": "/a/b",
    "name": "José",
}
VERSIONS = {"v3": ProtocolVersion3, "v4": ProtocolVersion4}


def public_key_pem(public: AsymmetricPublicKey) -> bytes:
    if public.protocol is ProtocolVersion3:
        point = ECC.import_key(public.key, curve_name="P-384")
        return point.export_key(format="PEM").encode()
    return public.key  # v4: raw 32-byte Ed25519 key


def python_tokens() -> list[dict]:
    tokens = []
    for name, protocol in VERSIONS.items():
        for purpose in ("local", "public"):
            if purpose == "local":
                key = SymmetricKey.generate(protocol)
                builder, extra = Builder.local(key), {"key": key.key.hex()}
            else:
                secret = AsymmetricSecretKey.generate(protocol)
                builder = Builder.public(secret)
                pem = public_key_pem(secret.get_public_key())
                extra = {"public_key_pem_hex": pem.hex()}
            token = (
                builder.with_claims(CLAIMS)
                .with_footer(FOOTER)
                .with_implicit_assertions(IMPLICIT)
                .encode()
            )
            tokens.append(
                {
                    "version": name,
                    "purpose": purpose,
                    "token": token,
                    "expected_claims": CLAIMS,
                    "expected_footer": json.dumps(
                        FOOTER, separators=(",", ":")
                    ).replace("/", "\\/"),
                    **extra,
                }
            )
    return tokens


def check_php_tokens(path: Path) -> int:
    failures = 0
    for t in json.loads(path.read_text()):
        protocol = VERSIONS[t["version"]]
        raw = bytes.fromhex(t["key"])
        label = f"{t['version']}.{t['purpose']}"
        rules = [ValidAt(), IssuedBy(CLAIMS["iss"])]
        try:
            if t["purpose"] == "local":
                parser = Parser.local(
                    SymmetricKey(raw, protocol),
                    rules=rules,
                    implicit_assertions=IMPLICIT,
                )
            else:
                parser = Parser.public(
                    AsymmetricPublicKey(raw, protocol),
                    rules=rules,
                    implicit_assertions=IMPLICIT,
                )
            token = parser.parse(t["token"])
            ok = token.claims == CLAIMS and token.footer_json() == FOOTER
            ok = ok and t["php_implicit_json"] == (
                json.dumps(IMPLICIT, separators=(",", ":")).replace("/", "\\/")
            )
            print(f"{'ok  ' if ok else 'FAIL'} pypaseto parsed PHP {label}")
            failures += not ok
        except Exception as e:  # noqa: BLE001 - report every case
            failures += 1
            print(f"FAIL pypaseto parsed PHP {label}: {type(e).__name__}: {e}")
    return failures


def main() -> int:
    docker = shutil.which("docker")
    if docker is None:
        print("This check needs Docker: https://docs.docker.com/get-docker/")
        return 2
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        (work / "interop.php").write_text((HERE / "interop.php").read_text())
        cases = {
            "python_tokens": python_tokens(),
            "implicit_assertions": IMPLICIT,
            "footer": FOOTER,
            "claims": CLAIMS,
        }
        (work / "cases.json").write_text(json.dumps(cases))
        command = (
            # paragonie/paseto needs PHP's gmp extension, which the composer
            # image doesn't include; build it with the image's own helper.
            "apk add -q --no-cache gmp-dev $PHPIZE_DEPS >/dev/null && "
            "docker-php-ext-install -j2 gmp >/dev/null 2>&1 && "
            f"composer require -q --no-interaction {PHP_PACKAGE} && "
            "composer show paragonie/paseto | grep -E '^versions' && "
            "php interop.php /app"
        )
        php = subprocess.run(  # noqa: S603
            [
                docker,
                "run",
                "--rm",
                "-v",
                f"{work}:/app",
                "-w",
                "/app",
                COMPOSER_IMAGE,
                "sh",
                "-c",
                command,
            ],
            check=False,
        )
        failures = int(php.returncode != 0)
        php_tokens = work / "php_tokens.json"
        if php_tokens.exists():
            failures += check_php_tokens(php_tokens)
        else:
            print("FAIL PHP produced no tokens")
            failures += 1
    print("interop OK" if not failures else "interop FAILED")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
