"""Admin command-line tool.

    python -m sentinelgate.cli create-admin --username admin

Public registration can only create normal users. This CLI, which needs direct
access to the database credentials, is the only way to create an admin.
"""

from __future__ import annotations

import argparse
import asyncio
import getpass
import sys

from sentinelgate.auth.passwords import PasswordService
from sentinelgate.auth.schemas import normalize_username
from sentinelgate.auth.service import UsernameTaken, WeakPassword, register_user
from sentinelgate.config import get_settings
from sentinelgate.db import Database
from sentinelgate.models import Role


def _read_password(from_stdin: bool) -> str:
    if from_stdin:
        return sys.stdin.readline().rstrip("\r\n")
    first = getpass.getpass("Password: ")
    if getpass.getpass("Repeat password: ") != first:
        raise SystemExit("error: passwords do not match")
    return first


async def _create_admin(username: str, password: str) -> int:
    settings = get_settings()
    db = Database(settings.database_url.get_secret_value())
    passwords = PasswordService(settings.max_concurrent_hashes)
    try:
        async with db.sessionmaker() as session:
            user = await register_user(session, passwords, username, password, role=Role.ADMIN)
    except WeakPassword as exc:
        print("error: password rejected:", *(f"  - {p}" for p in exc.problems), sep="\n")
        return 2
    except UsernameTaken:
        print(f"error: user '{username}' already exists")
        return 2
    finally:
        await db.dispose()
    print(f"created admin '{user.username}' (id {user.id})")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m sentinelgate.cli",
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    sub = parser.add_subparsers(dest="command", required=True)

    create = sub.add_parser("create-admin", help="create an admin account")
    create.add_argument("--username", required=True)
    create.add_argument(
        "--password-stdin",
        action="store_true",
        help="read the password from standard input instead of prompting",
    )

    args = parser.parse_args(argv)
    if args.command == "create-admin":
        try:
            username = normalize_username(args.username)
        except ValueError as exc:
            print(f"error: {exc}")
            return 2
        return asyncio.run(_create_admin(username, _read_password(args.password_stdin)))
    return 1  # pragma: no cover - argparse enforces a known command


if __name__ == "__main__":
    sys.exit(main())
