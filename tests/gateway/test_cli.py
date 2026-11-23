"""The admin CLI: admin creation (with MFA), MFA reset and signing-key management."""

from __future__ import annotations

import asyncio
import io
import os
import re
import sys
from collections.abc import Iterator
from pathlib import Path

import anyio
import pyotp
import pytest
from fastapi import FastAPI
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import create_async_engine

from sentinelgate import cli
from sentinelgate.config import Settings, get_settings
from sentinelgate.models import SigningKey, User
from tests.conftest import ROOT, STRONG_PASSWORD, ensure_signing_key
from tests.helpers import Account

pytestmark = pytest.mark.integration


def cli_environment(settings: Settings) -> dict[str, str]:
    return {
        "SG_DATABASE_URL": settings.database_url.get_secret_value(),
        "SG_REDIS_URL": settings.redis_url.get_secret_value(),
        "SG_KEY_ENCRYPTION_KEY": settings.key_encryption_key.get_secret_value(),
        "SG_EDGE_SECRET": settings.edge_secret.get_secret_value(),
        "SG_INTERNAL_ASSERTION_SECRET": settings.internal_assertion_secret.get_secret_value(),
    }


async def test_create_admin_end_to_end(
    app: FastAPI, client: object, settings: Settings, tmp_path: Path
) -> None:
    """Runs the real command in a separate process, then logs in with the printed secret."""
    env = {**os.environ, **cli_environment(settings), "PYTHONPATH": str(ROOT / "gateway")}
    with anyio.fail_after(60):
        result = await anyio.run_process(
            [sys.executable, "-m", "sentinelgate.cli", "create-admin", "--username", "Root.Admin",
             "--password-stdin"],
            input=(STRONG_PASSWORD + "\n").encode(), env=env, cwd=tmp_path, check=False,
        )  # fmt: skip
    output = result.stdout.decode("utf-8", "replace") + result.stderr.decode("utf-8", "replace")
    output = output.replace("\r\n", "\n")
    assert result.returncode == 0, output
    assert "created admin 'root.admin'" in output
    secret = re.search(r"enter this secret manually: ([A-Z2-7]+)", output)
    assert secret is not None
    assert len(re.findall(r"^  [A-Z2-7]{4}(?:-[A-Z2-7]{4}){3}$", output, re.M)) == 10

    async with app.state.db.sessionmaker() as session:
        user = await session.scalar(select(User).where(User.username == "root.admin"))
    assert user is not None and user.role == "admin" and user.totp_enabled

    resp = await Account(client, "root.admin").login_with_mfa(secret.group(1))  # type: ignore[arg-type]
    assert resp.status_code == 200
    await ensure_signing_key(app)


@pytest.fixture
def cli_env(settings: Settings, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Iterator[str]:
    """Point the in-process CLI at the test database and start from empty user tables."""
    for key, value in cli_environment(settings).items():
        monkeypatch.setenv(key, value)
    monkeypatch.chdir(tmp_path)  # keep the developer's .env out of the picture
    get_settings.cache_clear()
    url = settings.database_url.get_secret_value()

    async def truncate() -> None:
        engine = create_async_engine(url)
        async with engine.begin() as conn:
            await conn.execute(text("TRUNCATE users CASCADE"))
        await engine.dispose()

    asyncio.run(truncate())
    yield url
    get_settings.cache_clear()


def run(monkeypatch: pytest.MonkeyPatch, *args: str, stdin: str = "") -> int:
    monkeypatch.setattr(sys, "stdin", io.StringIO(stdin))
    return cli.main(list(args))


def scalar(url: str, statement: object) -> object:
    async def query() -> object:
        engine = create_async_engine(url)
        async with engine.connect() as conn:
            value = (await conn.execute(statement)).scalar()  # type: ignore[call-overload]
        await engine.dispose()
        return value

    return asyncio.run(query())


@pytest.mark.usefixtures("cli_env")
def test_duplicate_admin_is_refused(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    args = ("create-admin", "--username", "root", "--password-stdin")
    assert run(monkeypatch, *args, stdin=STRONG_PASSWORD) == 0
    assert run(monkeypatch, *args, stdin=STRONG_PASSWORD) == 2
    assert "already exists" in capsys.readouterr().out


@pytest.mark.usefixtures("cli_env")
def test_password_policy_applies_to_admins(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    code = run(monkeypatch, "create-admin", "--username", "root", "--password-stdin",
               stdin="password1234")  # fmt: skip
    assert code == 2
    assert "breached" in capsys.readouterr().out


@pytest.mark.usefixtures("cli_env")
def test_bad_username_is_rejected(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    assert run(monkeypatch, "create-admin", "--username", "x", "--password-stdin") == 2
    assert run(monkeypatch, "reset-mfa", "--username", "x") == 2
    assert "username must be" in capsys.readouterr().out


@pytest.mark.usefixtures("cli_env")
def test_interactive_prompt_requires_matching_passwords(monkeypatch: pytest.MonkeyPatch) -> None:
    answers = iter([STRONG_PASSWORD, STRONG_PASSWORD + "typo"])
    monkeypatch.setattr(cli.getpass, "getpass", lambda _prompt: next(answers))
    with pytest.raises(SystemExit, match="do not match"):
        cli.main(["create-admin", "--username", "root"])


@pytest.mark.usefixtures("cli_env")
def test_interactive_prompt_creates_admin(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cli.getpass, "getpass", lambda _prompt: STRONG_PASSWORD)
    assert cli.main(["create-admin", "--username", "root"]) == 0


@pytest.mark.usefixtures("cli_env")
def test_reset_mfa_issues_a_new_secret(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    args = ("create-admin", "--username", "root", "--password-stdin")
    run(monkeypatch, *args, stdin=STRONG_PASSWORD)
    first = re.search(r"manually: (\w+)", capsys.readouterr().out)
    assert run(monkeypatch, "reset-mfa", "--username", "root") == 0
    out = capsys.readouterr().out
    second = re.search(r"manually: (\w+)", out)
    assert first and second and first.group(1) != second.group(1)
    assert "MFA reset for 'root'" in out
    assert pyotp.TOTP(second.group(1)).now().isdigit()
    assert run(monkeypatch, "reset-mfa", "--username", "nobody") == 2


def test_signing_key_commands(
    cli_env: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    active = select(func.count()).select_from(SigningKey).where(SigningKey.status == "active")
    assert run(monkeypatch, "ensure-signing-key") == 0
    assert "present" in capsys.readouterr().out
    before = scalar(cli_env, select(SigningKey.kid).where(SigningKey.status == "active"))
    assert run(monkeypatch, "rotate-keys") == 0
    assert "new active signing key" in capsys.readouterr().out
    after = scalar(cli_env, select(SigningKey.kid).where(SigningKey.status == "active"))
    assert before != after
    assert scalar(cli_env, active) == 1
    old_private = select(SigningKey.private_key_encrypted).where(SigningKey.kid == before)
    assert scalar(cli_env, old_private) is None  # private half destroyed on rotation


async def test_mint_expired_token_produces_only_expired_tokens(
    app: FastAPI, client: object, settings: Settings, tmp_path: Path
) -> None:
    from sentinelgate.tokens.access import TokenRejected
    from tests.helpers import create_user

    await create_user(app, "victim")
    env = {**os.environ, **cli_environment(settings), "PYTHONPATH": str(ROOT / "gateway")}
    with anyio.fail_after(60):
        command = [sys.executable, "-m", "sentinelgate.cli", "mint-expired-token"]
        result = await anyio.run_process(
            [*command, "--username", "victim"], env=env, cwd=tmp_path, check=False
        )
    assert result.returncode == 0, result.stderr.decode()
    token = result.stdout.decode().strip().splitlines()[-1]
    with pytest.raises(TokenRejected) as exc:
        await app.state.tokens.verify(token)
    assert exc.value.reason == "expired"


@pytest.mark.usefixtures("cli_env")
def test_mint_expired_token_is_refused_in_production(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("SG_ENV", "prod")
    get_settings.cache_clear()
    assert run(monkeypatch, "mint-expired-token", "--username", "anyone") == 2
    assert "disabled in production" in capsys.readouterr().out


@pytest.mark.usefixtures("cli_env")
def test_unban_and_verify_audit_commands(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    assert run(monkeypatch, "unban", "--ip", "not-an-ip") == 2
    assert run(monkeypatch, "unban", "--ip", "192.0.2.55") == 0
    assert "was not banned" in capsys.readouterr().out
    assert run(monkeypatch, "verify-audit") in (0, 1)
    assert "audit chain" in capsys.readouterr().out.lower()
