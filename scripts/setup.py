"""Generate local secrets for SentinelGate: a TLS certificate chain and a .env file.

Run once after cloning (from the repository root):

    python scripts/setup.py

Re-running is safe: existing secrets are kept. Options:
    --rotate-tls   issue a fresh CA and server certificate
    --force-env    regenerate every secret in .env (existing tokens/sessions become invalid)

Everything this script writes (secrets/ and .env) is gitignored.

The local CA carries X.509 name constraints, so even if its private key leaked it
could only sign certificates for localhost-style names, never for real websites.
"""

from __future__ import annotations

import argparse
import datetime as dt
import ipaddress
import os
import secrets
import sys
from pathlib import Path

try:
    from cryptography import x509
    from cryptography.fernet import Fernet
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
except ImportError:  # pragma: no cover - guidance for first-time users
    sys.exit("Missing dependency. Run:  pip install -r requirements-dev.txt")

ROOT = Path(__file__).resolve().parent.parent
TLS_DIR = ROOT / "secrets" / "tls"
ENV_FILE = ROOT / ".env"

# Names the server certificate is valid for (browser, dashboard and simulator on this machine).
SERVER_DNS_NAMES = ("localhost",)
SERVER_IPS = ("127.0.0.1", "::1")
PERMITTED_DNS = ("localhost",)
PERMITTED_NETS = ("127.0.0.0/8", "::1/128")

LOCAL_PG_PORT = 5433
LOCAL_REDIS_PORT = 6380


def _write_private(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    if os.name != "nt":
        path.chmod(0o600)


def _pem_key(key: ec.EllipticCurvePrivateKey) -> bytes:
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


def generate_tls(force: bool) -> None:
    ca_crt, ca_key = TLS_DIR / "ca.crt", TLS_DIR / "ca.key"
    srv_crt, srv_key = TLS_DIR / "server.crt", TLS_DIR / "server.key"
    if not force and all(p.exists() for p in (ca_crt, ca_key, srv_crt, srv_key)):
        print("TLS: existing certificates kept (use --rotate-tls to reissue)")
        return

    now = dt.datetime.now(dt.UTC)

    ca_private = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "SentinelGate Local Dev"),
            x509.NameAttribute(NameOID.COMMON_NAME, "SentinelGate Local Dev CA"),
        ]
    )
    constraints = x509.NameConstraints(
        permitted_subtrees=[
            *(x509.DNSName(n) for n in PERMITTED_DNS),
            *(x509.IPAddress(ipaddress.ip_network(n)) for n in PERMITTED_NETS),
        ],
        excluded_subtrees=None,
    )
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_private.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=730))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=False,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(constraints, critical=True)
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(ca_private.public_key()), critical=False
        )
        .sign(ca_private, hashes.SHA256())
    )

    srv_private = ec.generate_private_key(ec.SECP256R1())
    san = x509.SubjectAlternativeName(
        [
            *(x509.DNSName(n) for n in SERVER_DNS_NAMES),
            *(x509.IPAddress(ipaddress.ip_address(i)) for i in SERVER_IPS),
        ]
    )
    srv_cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")]))
        .issuer_name(ca_name)
        .public_key(srv_private.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        # 397 days is the maximum lifetime browsers accept for server certificates.
        .not_valid_after(now + dt.timedelta(days=397))
        .add_extension(san, critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_private.public_key()),
            critical=False,
        )
        .sign(ca_private, hashes.SHA256())
    )

    _write_private(ca_key, _pem_key(ca_private))
    _write_private(srv_key, _pem_key(srv_private))
    ca_crt.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
    srv_crt.write_bytes(srv_cert.public_bytes(serialization.Encoding.PEM))
    print(f"TLS: wrote local CA and server certificate to {TLS_DIR.relative_to(ROOT)}")


def _read_env(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    if not path.exists():
        return values
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        values[key.strip()] = value.strip()
    return values


def _token() -> str:
    # URL-safe alphabet, so the values can be embedded in connection URLs unescaped.
    return secrets.token_urlsafe(32)


def generate_env(
    force: bool, pg_port: int = LOCAL_PG_PORT, redis_port: int = LOCAL_REDIS_PORT
) -> None:
    existing = {} if force else _read_env(ENV_FILE)

    def keep(key: str, default: str) -> str:
        return existing.get(key) or default

    v: dict[str, str] = {
        "SG_ENV": keep("SG_ENV", "dev"),
        "SG_PUBLIC_BASE_URL": keep("SG_PUBLIC_BASE_URL", "https://localhost:8443"),
        "POSTGRES_USER": keep("POSTGRES_USER", "sentinelgate"),
        "POSTGRES_DB": keep("POSTGRES_DB", "sentinelgate"),
        "POSTGRES_PASSWORD": keep("POSTGRES_PASSWORD", _token()),
        "REDIS_PASSWORD": keep("REDIS_PASSWORD", _token()),
        "SG_KEY_ENCRYPTION_KEY": keep("SG_KEY_ENCRYPTION_KEY", Fernet.generate_key().decode()),
        "SG_EDGE_SECRET": keep("SG_EDGE_SECRET", _token()),
        "SG_INTERNAL_ASSERTION_SECRET": keep("SG_INTERNAL_ASSERTION_SECRET", _token()),
    }
    # Derived URLs for native Windows mode (scripts/local.py) and local test runs.
    pg = f"{v['POSTGRES_USER']}:{v['POSTGRES_PASSWORD']}@127.0.0.1:{pg_port}"
    redis = f"redis://:{v['REDIS_PASSWORD']}@127.0.0.1:{redis_port}"
    v["SG_DATABASE_URL"] = f"postgresql+asyncpg://{pg}/{v['POSTGRES_DB']}"
    v["SG_REDIS_URL"] = f"{redis}/0"
    v["SG_TEST_DATABASE_URL"] = f"postgresql+asyncpg://{pg}/{v['POSTGRES_DB']}_test"
    v["SG_TEST_REDIS_URL"] = f"{redis}/15"

    lines = [
        "# Generated by scripts/setup.py. Never commit this file.",
        *(f"{k}={val}" for k, val in v.items()),
    ]
    ENV_FILE.write_text("\n".join(lines) + "\n", encoding="utf-8")
    if os.name != "nt":
        ENV_FILE.chmod(0o600)
    action = "regenerated" if force or not existing else "updated (existing secrets kept)"
    print(f".env: {action}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawTextHelpFormatter
    )
    parser.add_argument("--rotate-tls", action="store_true", help="issue a new CA and server cert")
    parser.add_argument("--force-env", action="store_true", help="regenerate every secret in .env")
    parser.add_argument(
        "--pg-port", type=int, default=LOCAL_PG_PORT, help="PostgreSQL port in URLs"
    )
    parser.add_argument(
        "--redis-port", type=int, default=LOCAL_REDIS_PORT, help="Redis port in URLs"
    )
    args = parser.parse_args(argv)

    generate_tls(args.rotate_tls)
    generate_env(args.force_env, args.pg_port, args.redis_port)

    ca = TLS_DIR / "ca.crt"
    print("\nOptional: trust the local CA so browsers accept https://localhost:8443")
    if os.name == "nt":
        print(f'  certutil -user -addstore Root "{ca}"     (current user only, no admin needed)')
    else:
        print(f"  Import {ca} into your browser or OS trust store.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
