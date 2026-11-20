"""Application factory.

Run with:  uvicorn sentinelgate.main:create_app --factory --no-proxy-headers
(--no-proxy-headers matters: the gateway decides itself which proxy to trust.)
"""

from __future__ import annotations

from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager

import httpx
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from sentinelgate import __version__
from sentinelgate.admin.events import router as admin_events_router
from sentinelgate.admin.routes import router as admin_router
from sentinelgate.auth.backoff import LoginBackoff
from sentinelgate.auth.mfa import MfaChallenges
from sentinelgate.auth.passwords import PasswordService
from sentinelgate.auth.routes import router as auth_router
from sentinelgate.config import Settings, get_settings
from sentinelgate.db import Database
from sentinelgate.dpop.proof import DpopVerifier
from sentinelgate.errors import install_error_handlers
from sentinelgate.events.sink import EventSink
from sentinelgate.events.stats import TrafficStats
from sentinelgate.health import router as health_router
from sentinelgate.logging_setup import configure_logging
from sentinelgate.proxy.allowlist import Allowlist
from sentinelgate.proxy.forwarder import Forwarder
from sentinelgate.proxy.router import router as proxy_router
from sentinelgate.redis_client import create_redis
from sentinelgate.tokens.access import AccessTokenService
from sentinelgate.tokens.keys import KeyRing
from sentinelgate.tokens.routes import router as keys_router
from sentinelgate.traffic.bans import BanList
from sentinelgate.traffic.edge import EdgeMiddleware
from sentinelgate.traffic.ratelimit import RateLimiter


def create_app(
    settings: Settings | None = None, upstream_transport: httpx.AsyncBaseTransport | None = None
) -> FastAPI:
    """Build the gateway. `upstream_transport` lets tests plug the backend in-process."""
    settings = settings or get_settings()
    configure_logging()
    allowlist = Allowlist.load()  # a broken allowlist stops startup instead of failing open

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncGenerator[None]:
        db = Database(settings.database_url.get_secret_value())
        redis = create_redis(settings.redis_url.get_secret_value())
        keyring = KeyRing(db.sessionmaker, settings.fernet(), settings.key_refresh_interval)
        events = EventSink(db.sessionmaker, redis)
        app.state.settings = settings
        app.state.db = db
        app.state.redis = redis
        app.state.keyring = keyring
        app.state.tokens = AccessTokenService(settings, keyring, redis)
        app.state.mfa = MfaChallenges(redis, settings.mfa_challenge_ttl, settings.mfa_max_attempts)
        app.state.dpop = DpopVerifier(settings, redis)
        app.state.limiter = RateLimiter(redis, settings)
        app.state.bans = BanList(redis, settings.ban_base_seconds, settings.ban_max_seconds)
        app.state.backoff = LoginBackoff(redis, settings)
        app.state.events = events
        app.state.stats = TrafficStats(redis)
        app.state.allowlist = allowlist
        app.state.forwarder = Forwarder(
            settings.upstream_url, settings.proxy_timeout, transport=upstream_transport
        )
        app.state.passwords = PasswordService(settings.max_concurrent_hashes)
        await app.state.passwords.warm_up()
        await events.start()
        try:
            yield
        finally:
            await events.stop()
            await app.state.forwarder.aclose()
            await redis.aclose()
            await db.dispose()

    app = FastAPI(
        title="SentinelGate",
        version=__version__,
        lifespan=lifespan,
        docs_url=None,
        redoc_url=None,
        openapi_url=None if settings.env == "prod" else "/openapi.json",
    )
    install_error_handlers(app)
    # Strict CORS: only the dashboard's own origin (plus any explicitly configured ones).
    app.add_middleware(
        CORSMiddleware,
        allow_origins=[settings.public_base_url, *settings.cors_extra_origins],
        allow_credentials=True,
        allow_methods=["GET", "POST", "DELETE"],
        allow_headers=["authorization", "dpop", "content-type"],
        max_age=600,
    )
    # Added last, so it runs first: bans and rate limits apply even to CORS preflights.
    app.add_middleware(EdgeMiddleware)
    app.include_router(health_router)
    app.include_router(keys_router)
    app.include_router(auth_router)
    app.include_router(admin_router)
    app.include_router(admin_events_router)
    app.include_router(proxy_router)
    return app
