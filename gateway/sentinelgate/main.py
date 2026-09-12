"""Application factory.

Run with:  uvicorn sentinelgate.main:create_app --factory --no-proxy-headers
(--no-proxy-headers matters: the gateway decides itself which proxy to trust.)
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI

from sentinelgate import __version__
from sentinelgate.auth.passwords import PasswordService
from sentinelgate.auth.routes import router as auth_router
from sentinelgate.config import Settings, get_settings
from sentinelgate.db import Database
from sentinelgate.errors import install_error_handlers
from sentinelgate.health import router as health_router
from sentinelgate.redis_client import create_redis


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or get_settings()

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        db = Database(settings.database_url.get_secret_value())
        redis = create_redis(settings.redis_url.get_secret_value())
        app.state.settings = settings
        app.state.db = db
        app.state.redis = redis
        app.state.passwords = PasswordService(settings.max_concurrent_hashes)
        await app.state.passwords.warm_up()
        try:
            yield
        finally:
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
    app.include_router(health_router)
    app.include_router(auth_router)
    return app
