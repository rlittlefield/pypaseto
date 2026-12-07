"""
Cross-check pypaseto against paragonie/paseto and paragonie/paserk, the PHP
reference implementations. Not run in CI: it needs Docker and network access.

    uv run python scripts/php_interop/run.py

It runs them in the official ``composer`` Docker image, for v3 to v6:
1. PHP parses local/public tokens made by pypaseto's Builder;
2. pypaseto's Parser parses tokens made by PHP's Builder;
3. each side reads the other's PASERKs: plain, wrapped, password-wrapped and
   sealed keys, and key IDs.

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
import warnings
from pathlib import Path

from Cryptodome.PublicKey import ECC

from paseto import Builder, Parser, PasetoExperimentalWarning, paserk
from paseto.keys.asymmetric_key import AsymmetricPublicKey, AsymmetricSecretKey
from paseto.keys.symmetric_key import SymmetricKey
from paseto.protocols.v3 import ProtocolVersion3
from paseto.protocols.v4 import ProtocolVersion4
from paseto.rules import IssuedBy, ValidAt

warnings.simplefilter("ignore", PasetoExperimentalWarning)
from paseto.experimental.sealing import SealingSecretKey  # noqa: E402
from paseto.experimental.v5 import ProtocolVersion5  # noqa: E402
from paseto.experimental.v6 import ProtocolVersion6  # noqa: E402

PHP_PACKAGES = "paragonie/paseto:^4.0.1 paragonie/paserk:^3"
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
VERSIONS = {
    "v3": ProtocolVersion3,
    "v4": ProtocolVersion4,
    "v5": ProtocolVersion5,
    "v6": ProtocolVersion6,
}
SEALING_KEYS = {
    "v3": AsymmetricSecretKey,
    "v4": AsymmetricSecretKey,
    "v5": SealingSecretKey,
    "v6": SealingSecretKey,
}
PASSWORD = "correct horse/ü"  # noqa: S105


def public_key_pem(public: AsymmetricPublicKey) -> bytes:
    if public.protocol is ProtocolVersion3:
        point = ECC.import_key(public.key, curve_name="P-384")
        return point.export_key(format="PEM").encode()
    return public.key  # raw Ed25519 or ML-DSA key


def sealing_key_for_php(key: AsymmetricSecretKey | SealingSecretKey) -> bytes:
    if key.protocol is ProtocolVersion3:
        # PHP only loads the older "EC PRIVATE KEY" PEM, not PKCS#8
        return key.ecc_key.export_key(format="PEM", use_pkcs8=False).encode()
    return key.key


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


def python_paserks() -> list[dict]:
    out = []
    for name, protocol in VERSIONS.items():
        local = SymmetricKey.generate(protocol)
        secret = AsymmetricSecretKey.generate(protocol)
        public = secret.get_public_key()
        wrapping = SymmetricKey.generate(protocol)
        sealing = SEALING_KEYS[name].generate(protocol)
        out.append(
            {
                "version": name,
                "wrapping": wrapping.to_paserk(),
                "local": local.to_paserk(),
                "secret": secret.to_paserk(),
                "public": public.to_paserk(),
                "lid": local.paserk_id(),
                "sid": secret.paserk_id(),
                "pid": public.paserk_id(),
                "local-wrap": paserk.wrap(local, wrapping),
                "secret-wrap": paserk.wrap(secret, wrapping),
                "local-pw": paserk.password_wrap(local, PASSWORD),
                "secret-pw": paserk.password_wrap(secret, PASSWORD),
                "sealing_key_hex": sealing_key_for_php(sealing).hex(),
                "seal": paserk.seal(local, sealing.get_public_key()),
            }
        )
    return out


def check_php_paserks(path: Path) -> int:
    failures = 0
    for p in json.loads(path.read_text()):
        protocol = VERSIONS[p["version"]]

        def keys(p=p, protocol=protocol):
            wrapping = SymmetricKey.from_paserk(p["wrapping"], protocol)
            local = SymmetricKey.from_paserk(p["local"], protocol)
            secret = AsymmetricSecretKey.from_paserk(p["secret"], protocol)
            public = AsymmetricPublicKey.from_paserk(p["public"], protocol)
            yield "public", secret.get_public_key().to_paserk(), p["public"]
            yield "lid", local.paserk_id(), p["lid"]
            yield "sid", secret.paserk_id(), p["sid"]
            yield "pid", public.paserk_id(), p["pid"]
            for kind in ("local", "secret"):
                key = paserk.unwrap(p[f"{kind}-wrap"], wrapping)
                yield f"{kind}-wrap", key.to_paserk(), p[kind]
                key = paserk.password_unwrap(p[f"{kind}-pw"], PASSWORD, protocol)
                yield f"{kind}-pw", key.to_paserk(), p[kind]
            sealing_class = SEALING_KEYS[p["version"]]
            sealing = sealing_class(bytes.fromhex(p["sealing_key_hex"]), protocol)
            yield "seal", paserk.unseal(p["seal"], sealing).to_paserk(), p["local"]

        label = f"pypaseto read PHP k{p['version'][1:]}"
        try:
            for kind, actual, expected in keys():
                ok = actual == expected
                print(f"{'ok  ' if ok else 'FAIL'} {label}.{kind}")
                failures += not ok
        except Exception as e:  # noqa: BLE001 - report every version
            failures += 1
            print(f"FAIL {label}: {type(e).__name__}: {e}")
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
            "python_paserks": python_paserks(),
            "password": PASSWORD,
            "implicit_assertions": IMPLICIT,
            "footer": FOOTER,
            "claims": CLAIMS,
        }
        command = (
            # paragonie/paseto needs PHP's gmp extension, which the composer
            # image doesn't include; build it with the image's own helper.
            "{ apk add -q --no-cache gmp-dev $PHPIZE_DEPS >/dev/null && "
            "docker-php-ext-install -j2 gmp >/dev/null 2>&1 && "
            f"composer require -q --no-interaction {PHP_PACKAGES} && "
            "composer show 'paragonie/pase*'; } </dev/null && "
            "php interop.php /app"  # reads the cases from stdin
        )
        php = subprocess.run(  # noqa: S603
            [
                docker,
                "run",
                "--rm",
                "-i",
                "-v",
                f"{work}:/app",
                "-w",
                "/app",
                COMPOSER_IMAGE,
                "sh",
                "-c",
                command,
            ],
            input=json.dumps(cases).encode(),
            check=False,
        )
        failures = int(php.returncode != 0)
        php_tokens = work / "php_tokens.json"
        if php_tokens.exists():
            failures += check_php_tokens(php_tokens)
        else:
            print("FAIL PHP produced no tokens")
            failures += 1
        php_paserks = work / "php_paserks.json"
        if php_paserks.exists():
            failures += check_php_paserks(php_paserks)
        else:
            print("FAIL PHP produced no PASERKs")
            failures += 1
    print("interop OK" if not failures else "interop FAILED")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
