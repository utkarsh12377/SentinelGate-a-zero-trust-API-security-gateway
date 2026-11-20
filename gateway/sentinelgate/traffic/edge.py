"""Edge middleware: the first thing every request meets inside the gateway.

Order (cheapest and most decisive checks first):
  1. assign a request id and resolve the client IP (trusted-proxy rules)
  2. banned IP?            -> 403 with Retry-After
  3. honeypot path?        -> 404, strike + escalating ban
  4. per-IP rate limit     -> 429 with Retry-After (stricter bucket on auth endpoints)
  5. hand over to the app; add security headers to every response
If Redis cannot be reached, the request is refused with 503 (fail closed).

Written as plain ASGI (not BaseHTTPMiddleware) so streaming responses are untouched.
"""

from __future__ import annotations

import json
import logging
import secrets
from typing import Any

from redis.exceptions import RedisError
from starlette.requests import Request
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from sentinelgate.events import record
from sentinelgate.traffic.bans import is_honeypot
from sentinelgate.traffic.client_ip import resolve_client_ip

log = logging.getLogger("sentinelgate.edge")

EXEMPT_PATHS = frozenset({"/healthz", "/readyz"})
AUTH_PATHS = frozenset({"/auth/login", "/auth/login/mfa", "/auth/register", "/auth/refresh"})
# Flood-type events are recorded once per IP per window; every request is still blocked.
AGGREGATION_WINDOW = 10

SECURITY_HEADERS: tuple[tuple[bytes, bytes], ...] = (
    (b"x-content-type-options", b"nosniff"),
    (b"x-frame-options", b"DENY"),
    (b"referrer-policy", b"no-referrer"),
    (b"content-security-policy", b"default-src 'none'; frame-ancestors 'none'"),
    (b"cross-origin-resource-policy", b"same-origin"),
    (b"permissions-policy", b"camera=(), microphone=(), geolocation=()"),
)


async def _respond(
    send: Send, status: int, body: dict[str, Any], headers: dict[str, str] | None = None
) -> None:
    payload = json.dumps(body).encode()
    raw_headers = [
        (b"content-type", b"application/json"),
        (b"content-length", str(len(payload)).encode()),
    ]
    raw_headers += [(k.encode(), v.encode()) for k, v in (headers or {}).items()]
    raw_headers += list(SECURITY_HEADERS)
    await send({"type": "http.response.start", "status": status, "headers": raw_headers})
    await send({"type": "http.response.body", "body": payload})


async def _record_once(request: Request, type_: str, severity: str, **detail: Any) -> None:
    """Record a flood-type event at most once per IP per window (keeps the log readable
    and the database safe during a flood); the request is still counted as blocked."""
    request.state.security_blocked = True
    ip = request.state.client_ip
    redis = request.app.state.redis
    if await redis.set(f"sg:agg:{type_}:{ip}", b"1", nx=True, ex=AGGREGATION_WINDOW):
        record(request, type_, severity, window_seconds=AGGREGATION_WINDOW, **detail)


async def _count(scope: Scope) -> None:
    """Feed the dashboard's allowed-vs-blocked chart. Never fails a request."""
    state = scope.get("state", {})
    try:
        await scope["app"].state.stats.count(blocked=bool(state.get("security_blocked")))
    except RedisError:
        log.warning("could not update traffic counters")


def framing_problem(scope: Scope) -> str | None:
    """Request-smuggling guard: refuse any request whose body length is ambiguous.

    If a front proxy and a back server disagree on where a request ends, an attacker
    can hide a second request inside the first. Never accept both Content-Length and
    Transfer-Encoding, conflicting Content-Lengths, or exotic transfer codings.
    """
    lengths = [v.strip() for k, v in scope["headers"] if k.lower() == b"content-length"]
    codings = [v.strip().lower() for k, v in scope["headers"] if k.lower() == b"transfer-encoding"]
    if lengths and codings:
        return "content_length_and_transfer_encoding"
    if len(set(lengths)) > 1:
        return "conflicting_content_length"
    if any(not v.isdigit() for v in lengths):
        return "invalid_content_length"
    if any(v != b"chunked" for v in codings):
        return "unsupported_transfer_encoding"
    return None


class EdgeMiddleware:
    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        try:
            await self._handle(scope, receive, send)
        finally:
            if scope["path"] not in EXEMPT_PATHS:
                await _count(scope)

    async def _handle(self, scope: Scope, receive: Receive, send: Send) -> None:
        state = scope["app"].state
        settings = state.settings
        client_ip = resolve_client_ip(
            scope, settings.trusted_proxies, settings.edge_secret.get_secret_value()
        )
        request_id = secrets.token_hex(8)
        scope.setdefault("state", {})
        scope["state"].update(client_ip=client_ip, request_id=request_id)
        request = Request(scope)
        path: str = scope["path"]

        framing = framing_problem(scope)
        if framing:
            # Nginx already rejects these; this is defence in depth for direct access.
            record(request, "request_smuggling_attempt", "high", reason=framing)
            await _respond(
                send, 400, {"detail": {"code": "ambiguous_request_framing"}},
                {"connection": "close", "x-request-id": request_id},
            )  # fmt: skip
            return

        if path not in EXEMPT_PATHS:
            try:
                ban_left = await state.bans.seconds_left(client_ip)
                if ban_left:
                    await _record_once(request, "banned_ip_request", "medium")
                    await _respond(
                        send, 403, {"detail": {"code": "ip_banned", "message": "Forbidden"}},
                        {"retry-after": str(ban_left), "x-request-id": request_id},
                    )  # fmt: skip
                    return
                if is_honeypot(path):
                    seconds = await state.bans.strike(client_ip, "honeypot")
                    record(request, "honeypot_triggered", "critical", ban_seconds=seconds)
                    await _respond(send, 404, {"detail": "Not Found"}, {"x-request-id": request_id})
                    return
                limiter = state.limiter
                limit = (
                    limiter.auth
                    if path in AUTH_PATHS and scope["method"] == "POST"
                    else limiter.per_ip
                )
                decision = await limiter.hit(limit, client_ip)
                if not decision.allowed:
                    await _record_once(request, "rate_limited", "low", bucket=limit.name)
                    body = {"detail": {"code": "rate_limited", "message": "Too many requests"}}
                    retry = str(decision.retry_after_seconds)
                    await _respond(
                        send, 429, body, {"retry-after": retry, "x-request-id": request_id}
                    )
                    return
            except RedisError as exc:
                log.error("redis unavailable at the edge: %s", type(exc).__name__)
                await _respond(
                    send, 503, {"detail": "Security backend unavailable"}, {"retry-after": "5"}
                )
                return

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = list(message.get("headers", []))
                present = {name.lower() for name, _ in headers}
                headers += [(k, v) for k, v in SECURITY_HEADERS if k not in present]
                if b"cache-control" not in present:
                    headers.append((b"cache-control", b"no-store"))
                headers.append((b"x-request-id", request_id.encode()))
                message = {**message, "headers": headers}
            await send(message)

        await self.app(scope, receive, send_with_headers)
