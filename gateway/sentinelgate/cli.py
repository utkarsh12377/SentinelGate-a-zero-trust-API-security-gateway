"""Admin command-line tool.

    python -m sentinelgate.cli create-admin --username admin
    python -m sentinelgate.cli reset-mfa --username admin
    python -m sentinelgate.cli ensure-signing-key
    python -m sentinelgate.cli rotate-keys
    python -m sentinelgate.cli unban --ip 127.0.0.2
    python -m sentinelgate.cli verify-audit
    python -m sentinelgate.cli mint-expired-token --username alice   (testing only)

Public registration can only create normal users. This CLI, which needs direct
access to the database credentials, is the only way to create an admin. Every
admin is enrolled in TOTP two-factor authentication at creation time.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import getpass
import ipaddress
import secrets
import sys
import time
import uuid
from collections.abc import Awaitable, Callable

import jwt
import qrcode
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from sentinelgate.auth.mfa import enroll
from sentinelgate.auth.passwords import PasswordService
from sentinelgate.auth.schemas import normalize_username
from sentinelgate.auth.service import UsernameTaken, WeakPassword, register_user
from sentinelgate.config import Settings, get_settings
from sentinelgate.db import Database
from sentinelgate.events.chain import ANCHOR_KEY, verify_chain
from sentinelgate.models import Role, User
from sentinelgate.redis_client import create_redis
from sentinelgate.tokens.access import TOKEN_TYPE
from sentinelgate.tokens.keys import (
    ALGORITHM,
    KeyRing,
    ensure_active_key,
    retire_expired_keys,
    rotate_signing_key,
)
from sentinelgate.tokens.refresh import revoke_user_sessions
from sentinelgate.traffic.bans import BanList


def _read_password(from_stdin: bool) -> str:
    if from_stdin:
        return sys.stdin.readline().rstrip("\r\n")
    first = getpass.getpass("Password: ")
    if getpass.getpass("Repeat password: ") != first:
        raise SystemExit("error: passwords do not match")
    return first


def _print_mfa(username: str, secret: str, uri: str, codes: list[str]) -> None:
    print(f"\nTwo-factor authentication for '{username}'")
    print("Scan this QR code with an authenticator app (Google Authenticator, Aegis, ...):\n")
    qr = qrcode.QRCode(border=1)
    qr.add_data(uri)
    try:
        qr.print_ascii(invert=True)
    except UnicodeEncodeError:
        print("(this terminal cannot draw the QR code; use the secret below)")
    print(f"\nOr enter this secret manually: {secret}")
    print(
        "\nRecovery codes (each works once; store them somewhere safe, they are not shown again):"
    )
    for code in codes:
        print(f"  {code}")


async def _with_db(action: Callable[[AsyncSession, Settings], Awaitable[int]]) -> int:
    settings = get_settings()
    db = Database(settings.database_url.get_secret_value())
    try:
        async with db.sessionmaker() as session:
            return await action(session, settings)
    finally:
        await db.dispose()


async def _create_admin(username: str, password: str) -> int:
    async def action(session: AsyncSession, settings: Settings) -> int:
        passwords = PasswordService(settings.max_concurrent_hashes)
        try:
            user = await register_user(session, passwords, username, password, role=Role.ADMIN)
        except WeakPassword as exc:
            print("error: password rejected:", *(f"  - {p}" for p in exc.problems), sep="\n")
            return 2
        except UsernameTaken:
            print(f"error: user '{username}' already exists")
            return 2
        secret, uri, codes = await enroll(session, settings.fernet(), user)
        print(f"created admin '{user.username}' (id {user.id})")
        _print_mfa(user.username, secret, uri, codes)
        return 0

    return await _with_db(action)


async def _reset_mfa(username: str) -> int:
    async def action(session: AsyncSession, settings: Settings) -> int:
        user = await session.scalar(select(User).where(User.username == username))
        if user is None:
            print(f"error: no user '{username}'")
            return 2
        secret, uri, codes = await enroll(session, settings.fernet(), user)
        revoked = await revoke_user_sessions(session, user.id, "mfa_reset")
        print(f"MFA reset for '{username}'; {len(revoked)} session(s) logged out")
        _print_mfa(username, secret, uri, codes)
        return 0

    return await _with_db(action)


async def _ensure_key() -> int:
    async def action(session: AsyncSession, settings: Settings) -> int:
        kid = await ensure_active_key(session, settings.fernet(), settings.key_overlap_seconds)
        print(f"created signing key {kid}" if kid else "active signing key present")
        return 0

    return await _with_db(action)


async def _rotate_keys() -> int:
    async def action(session: AsyncSession, settings: Settings) -> int:
        retired = await retire_expired_keys(session)
        kid = await rotate_signing_key(session, settings.fernet(), settings.key_overlap_seconds)
        print(f"new active signing key {kid}; previous key published for another "
              f"{settings.key_overlap_seconds}s; {retired} expired key(s) retired")  # fmt: skip
        return 0

    return await _with_db(action)


async def _unban(ip: str) -> int:
    settings = get_settings()
    redis = create_redis(settings.redis_url.get_secret_value())
    try:
        bans = BanList(redis, settings.ban_base_seconds, settings.ban_max_seconds)
        lifted = await bans.lift(ip)
    finally:
        await redis.aclose()
    print(f"ban on {ip} lifted" if lifted else f"{ip} was not banned")
    return 0


async def _verify_audit() -> int:
    settings = get_settings()
    redis = create_redis(settings.redis_url.get_secret_value())
    try:
        raw = await redis.get(ANCHOR_KEY)
    finally:
        await redis.aclose()
    anchor = None
    if raw:
        anchor_id, _, anchor_hash = raw.decode().partition(":")
        anchor = (int(anchor_id), anchor_hash)

    async def action(session: AsyncSession, _: Settings) -> int:
        report = await verify_chain(session, anchor)
        if report.ok:
            print(f"audit chain OK: {report.checked} event(s) verified")
            return 0
        print(f"AUDIT CHAIN BROKEN at event {report.broken_at_id}: {report.reason}")
        return 1

    return await _with_db(action)


async def _mint_expired_token(username: str) -> int:
    """Print a correctly signed access token that expired ten minutes ago.

    For the attack simulator's expired-token scenario: it proves the gateway checks
    `exp` on tokens whose signature is valid. The token can never authenticate (it is
    already expired when printed), and the command is refused when SG_ENV=prod.
    """
    settings = get_settings()
    if settings.env == "prod":
        print("error: mint-expired-token is disabled in production")
        return 2
    db = Database(settings.database_url.get_secret_value())
    try:
        async with db.sessionmaker() as session:
            user = await session.scalar(select(User).where(User.username == username))
        if user is None:
            print(f"error: no user '{username}'")
            return 2
        key = await KeyRing(db.sessionmaker, settings.fernet(), 30).signing_key()
    finally:
        await db.dispose()
    now = int(time.time())
    claims = {
        "iss": settings.jwt_issuer,
        "aud": settings.jwt_audience,
        "sub": str(user.id),
        "iat": now - 1200,
        "nbf": now - 1200,
        "exp": now - 600,
        "jti": secrets.token_urlsafe(16),
        "role": user.role,
        "sid": str(uuid.uuid4()),
        "amr": ["pwd"],
    }
    headers = {"kid": key.kid, "typ": TOKEN_TYPE}
    print(jwt.encode(claims, key.private_key, algorithm=ALGORITHM, headers=headers))
    return 0


def _username(raw: str) -> str | None:
    try:
        return normalize_username(raw)
    except ValueError as exc:
        print(f"error: {exc}")
        return None


def main(argv: list[str] | None = None) -> int:
    # QR codes use block characters; make sure the console can print them.
    if hasattr(sys.stdout, "reconfigure"):
        with contextlib.suppress(ValueError, OSError):
            sys.stdout.reconfigure(encoding="utf-8")
    parser = argparse.ArgumentParser(
        prog="python -m sentinelgate.cli",
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    sub = parser.add_subparsers(dest="command", required=True)

    create = sub.add_parser("create-admin", help="create an admin account (with TOTP MFA)")
    create.add_argument("--username", required=True)
    create.add_argument(
        "--password-stdin",
        action="store_true",
        help="read the password from standard input instead of prompting",
    )
    reset = sub.add_parser("reset-mfa", help="re-enrol MFA and log the user out everywhere")
    reset.add_argument("--username", required=True)
    sub.add_parser("ensure-signing-key", help="create the first JWT signing key if missing")
    sub.add_parser("rotate-keys", help="rotate the JWT signing key (old key kept for overlap)")
    unban = sub.add_parser("unban", help="lift an automatic IP ban and forget its strikes")
    unban.add_argument("--ip", required=True)
    sub.add_parser("verify-audit", help="check the security-event hash chain for tampering")
    mint = sub.add_parser(
        "mint-expired-token", help="print an already-expired token (simulator/testing only)"
    )
    mint.add_argument("--username", required=True)

    args = parser.parse_args(argv)
    if args.command == "create-admin":
        username = _username(args.username)
        if username is None:
            return 2
        return asyncio.run(_create_admin(username, _read_password(args.password_stdin)))
    if args.command == "reset-mfa":
        username = _username(args.username)
        return 2 if username is None else asyncio.run(_reset_mfa(username))
    if args.command == "ensure-signing-key":
        return asyncio.run(_ensure_key())
    if args.command == "rotate-keys":
        return asyncio.run(_rotate_keys())
    if args.command == "unban":
        try:
            ip = str(ipaddress.ip_address(args.ip))
        except ValueError:
            print(f"error: not an IP address: {args.ip}")
            return 2
        return asyncio.run(_unban(ip))
    if args.command == "verify-audit":
        return asyncio.run(_verify_audit())
    if args.command == "mint-expired-token":
        username = _username(args.username)
        return 2 if username is None else asyncio.run(_mint_expired_token(username))
    return 1  # pragma: no cover - argparse enforces a known command


if __name__ == "__main__":
    sys.exit(main())
