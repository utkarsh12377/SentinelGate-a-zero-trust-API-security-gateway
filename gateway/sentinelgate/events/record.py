"""Helpers that turn "something happened during this request" into a SecurityEvent."""

from __future__ import annotations

from typing import Any

from starlette.requests import Request

from sentinelgate.events.model import SecurityEvent, redact


def client_ip(request: Request) -> str | None:
    """The resolved client IP (set by the edge middleware), else the TCP peer."""
    resolved = getattr(request.state, "client_ip", None)
    if resolved:
        return resolved
    return request.client.host if request.client else None


def record(
    request: Request,
    type_: str,
    severity: str,
    action: str = "blocked",
    *,
    user_id: str | None = None,
    **detail: Any,
) -> SecurityEvent:
    """Emit a security event for the current request.

    Marking the request as blocked lets the edge middleware count it in the
    "allowed vs blocked" statistics.
    """
    if action == "blocked":
        request.state.security_blocked = True
    if user_id is None:
        principal = getattr(request.state, "principal", None)
        user_id = str(principal.user_id) if principal is not None else None
    event = SecurityEvent(
        type=type_,
        severity=severity,
        action=action,
        ip=client_ip(request),
        method=request.method,
        path=request.url.path[:256],
        user_id=user_id,
        request_id=getattr(request.state, "request_id", None),
        detail=redact(detail),
    )
    request.app.state.events.emit(event)
    return event
