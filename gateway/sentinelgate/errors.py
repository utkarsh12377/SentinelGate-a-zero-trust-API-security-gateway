"""Fail-closed error handling.

If a security dependency (Redis, PostgreSQL) is unavailable, the gateway answers
503 and lets nothing through. It never falls back to "allow".
Error bodies are generic: no stack traces, driver messages or connection strings.
"""

from __future__ import annotations

import logging

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from redis.exceptions import RedisError
from sqlalchemy.exc import DBAPIError, InterfaceError, OperationalError

from sentinelgate.tokens.keys import KeyUnavailable

log = logging.getLogger("sentinelgate.errors")

UNAVAILABLE = {"detail": "Security backend unavailable"}


def _unavailable(request: Request, exc: Exception, backend: str) -> JSONResponse:
    # Log the exception class only: driver messages can include hostnames or DSNs.
    log.error(
        "%s unavailable on %s %s: %s", backend, request.method, request.url.path, type(exc).__name__
    )
    return JSONResponse(UNAVAILABLE, status_code=503, headers={"Retry-After": "5"})


def install_error_handlers(app: FastAPI) -> None:
    @app.exception_handler(RequestValidationError)
    async def validation_failed(request: Request, exc: RequestValidationError) -> JSONResponse:
        # FastAPI's default body echoes each rejected "input" back to the client. For a
        # password field that would reflect the secret into responses and proxy logs,
        # so only the location, message and error type are returned.
        errors = [
            {"loc": list(err.get("loc", ())), "msg": err.get("msg", ""), "type": err.get("type")}
            for err in exc.errors()
        ]
        return JSONResponse({"detail": errors}, status_code=422)

    @app.exception_handler(RedisError)
    async def redis_unavailable(request: Request, exc: RedisError) -> JSONResponse:
        return _unavailable(request, exc, "redis")

    @app.exception_handler(KeyUnavailable)
    async def keys_unavailable(request: Request, exc: KeyUnavailable) -> JSONResponse:
        return _unavailable(request, exc, "signing keys")

    @app.exception_handler(OperationalError)
    @app.exception_handler(InterfaceError)
    async def database_unavailable(request: Request, exc: DBAPIError) -> JSONResponse:
        return _unavailable(request, exc, "database")

    @app.exception_handler(ConnectionError)
    @app.exception_handler(TimeoutError)
    async def connection_failed(request: Request, exc: Exception) -> JSONResponse:
        return _unavailable(request, exc, "backend")
