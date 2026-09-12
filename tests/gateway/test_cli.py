"""The admin CLI is the only way to create an admin account."""

from __future__ import annotations

import asyncio
import io
import os
import sys
from collections.abc import Iterator
from pathlib import Path

import anyio
import pytest
from fastapi import FastAPI
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import create_async_engine

from sentinelgate import cli
from sentinelgate.config import Settings, get_settings
from sentinelgate.models import User
from tests.conftest import ROOT, STRONG_PASSWORD, reset_state

pytestmark = pytest.mark.integration


async def test_create_admin_end_to_end(app: FastAPI, settings: Settings, tmp_path: Path) -> None:
    """Runs the real command in a separate process, exactly as an operator would."""
    await reset_state(app)
    env = {
        **os.environ,
        "SG_DATABASE_URL": settings.database_url.get_secret_value(),
        "SG_REDIS_URL": settings.redis_url.get_secret_value(),
        "PYTHONPATH": str(ROOT / "gateway"),
    }
    with anyio.fail_after(60):
        result = await anyio.run_process(
            [sys.executable, "-m", "sentinelgate.cli", "create-admin", "--username", "Root.Admin",
             "--password-stdin"],
            input=(STRONG_PASSWORD + "\n").encode(), env=env, cwd=tmp_path, check=False,
        )  # fmt: skip
    output = result.stdout.decode() + result.stderr.decode()
    assert result.returncode == 0, output
    assert "created admin 'root.admin'" in output
    async with app.state.db.sessionmaker() as session:
        user = await session.scalar(select(User).where(User.username == "root.admin"))
    assert user is not None and user.role == "admin"


@pytest.fixture
def cli_env(settings: Settings, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Iterator[None]:
    """Point the in-process CLI at the test database and start from an empty table."""
    url = settings.database_url.get_secret_value()
    monkeypatch.setenv("SG_DATABASE_URL", url)
    monkeypatch.setenv("SG_REDIS_URL", settings.redis_url.get_secret_value())
    monkeypatch.chdir(tmp_path)  # keep the developer's .env out of the picture
    get_settings.cache_clear()

    async def truncate() -> None:
        engine = create_async_engine(url)
        async with engine.begin() as conn:
            await conn.execute(text("TRUNCATE users CASCADE"))
        await engine.dispose()

    asyncio.run(truncate())
    yield
    get_settings.cache_clear()


def run(monkeypatch: pytest.MonkeyPatch, *args: str, stdin: str = "") -> int:
    monkeypatch.setattr(sys, "stdin", io.StringIO(stdin))
    return cli.main(list(args))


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
