"""Shared test fixtures.

Integration tests run against real PostgreSQL and Redis:
  - locally:  python scripts/local.py test          (native Windows services)
  - in CI:    PostgreSQL/Redis installed on the runner, URLs passed via
              SG_TEST_DATABASE_URL / SG_TEST_REDIS_URL

Safety: the fixtures wipe data between tests, so they refuse to run unless the
database name ends in "_test" and the Redis database is not 0.
"""

from __future__ import annotations

import os
from collections.abc import AsyncIterator
from pathlib import Path
from urllib.parse import urlsplit

import httpx
import pytest
import pytest_asyncio
from alembic import command
from alembic.config import Config
from cryptography.fernet import Fernet
from fastapi import FastAPI
from sqlalchemy import text
from sqlalchemy.engine import Connection
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine

from demo_backend.app import BackendSettings
from demo_backend.app import create_app as create_backend
from sentinelgate.config import Settings
from sentinelgate.main import create_app
from sentinelgate.models import Base
from sentinelgate.tokens.keys import ensure_active_key

ROOT = Path(__file__).resolve().parent.parent
PUBLIC_BASE_URL = "https://localhost:8443"


def _dotenv() -> dict[str, str]:
    path = ROOT / ".env"
    if not path.exists():
        return {}
    values = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            key, _, value = line.partition("=")
            values[key.strip()] = value.strip()
    return values


def _test_urls() -> tuple[str, str]:
    env = {**_dotenv(), **os.environ}
    db_url, redis_url = env.get("SG_TEST_DATABASE_URL"), env.get("SG_TEST_REDIS_URL")
    if not db_url or not redis_url:
        pytest.exit(
            "SG_TEST_DATABASE_URL / SG_TEST_REDIS_URL are not set. "
            "Run `python scripts/setup.py`, then `python scripts/local.py test`.",
            returncode=2,
        )
    if not urlsplit(db_url).path.endswith("_test"):
        pytest.exit("refusing to run: test database name must end with '_test'", returncode=2)
    if urlsplit(redis_url).path in ("", "/", "/0"):
        pytest.exit("refusing to run: use a non-zero Redis database for tests", returncode=2)
    return db_url, redis_url


TEST_KEK = Fernet.generate_key().decode()
TEST_EDGE_SECRET = "test-edge-secret-" + Fernet.generate_key().decode()[:16]
TEST_ASSERTION_SECRET = "test-assertion-secret-" + Fernet.generate_key().decode()[:16]


@pytest.fixture(scope="session")
def settings() -> Settings:
    db_url, redis_url = _test_urls()
    return Settings(
        _env_file=None,
        env="test",
        database_url=db_url,
        redis_url=redis_url,
        public_base_url=PUBLIC_BASE_URL,
        key_encryption_key=TEST_KEK,
        edge_secret=TEST_EDGE_SECRET,
        internal_assertion_secret=TEST_ASSERTION_SECRET,
    )


def alembic_config(connection: Connection | None = None) -> Config:
    cfg = Config(str(ROOT / "gateway" / "alembic.ini"))
    cfg.attributes["connection"] = connection
    return cfg


def _upgrade(connection: Connection) -> None:
    command.upgrade(alembic_config(connection), "head")


@pytest_asyncio.fixture(scope="session")
async def migrated_engine(settings: Settings) -> AsyncIterator[AsyncEngine]:
    """Fresh schema built by running every migration, once per test session."""
    engine = create_async_engine(settings.database_url.get_secret_value())
    try:
        async with engine.begin() as conn:
            await conn.execute(text("DROP SCHEMA public CASCADE"))
            await conn.execute(text("CREATE SCHEMA public"))
            await conn.run_sync(_upgrade)
    except OSError as exc:  # includes ConnectionRefusedError and socket timeouts
        pytest.exit(
            f"PostgreSQL is not reachable ({type(exc).__name__}). "
            "Start it with `python scripts/local.py start`.",
            returncode=2,
        )
    yield engine
    await engine.dispose()


async def ensure_signing_key(app: FastAPI) -> None:
    settings: Settings = app.state.settings
    async with app.state.db.sessionmaker() as session:
        await ensure_active_key(session, settings.fernet(), settings.key_overlap_seconds)
    await app.state.keyring.refresh(force=True)


def backend_app() -> FastAPI:
    return create_backend(BackendSettings(internal_assertion_secret=TEST_ASSERTION_SECRET))


@pytest_asyncio.fixture(scope="session")
async def app(settings: Settings, migrated_engine: AsyncEngine) -> AsyncIterator[FastAPI]:
    # The demo backend runs in-process; the gateway reaches it through an ASGI transport.
    application = create_app(settings, upstream_transport=httpx.ASGITransport(app=backend_app()))
    async with application.router.lifespan_context(application):
        await ensure_signing_key(application)
        yield application


# Signing keys survive between tests (they are infrastructure, not test data).
_PRESERVED_TABLES = {"signing_keys"}


async def reset_state(app: FastAPI) -> None:
    await app.state.events.flush()  # let the background writer finish the previous test
    tables = ", ".join(
        t.name for t in reversed(Base.metadata.sorted_tables) if t.name not in _PRESERVED_TABLES
    )
    async with app.state.db.engine.begin() as conn:
        await conn.execute(text(f"TRUNCATE {tables} RESTART IDENTITY CASCADE"))
    await app.state.redis.flushdb()
    await ensure_signing_key(app)


def new_client(app: FastAPI, **kwargs: object) -> httpx.AsyncClient:
    """A separate client (own cookie jar), e.g. to play a second user or an attacker."""
    transport = httpx.ASGITransport(app=app, **kwargs)  # type: ignore[arg-type]
    return httpx.AsyncClient(transport=transport, base_url=PUBLIC_BASE_URL)


@pytest_asyncio.fixture
async def client(app: FastAPI) -> AsyncIterator[httpx.AsyncClient]:
    await reset_state(app)
    async with new_client(app) as http:
        yield http


STRONG_PASSWORD = "correct-horse-battery-staple-42"
