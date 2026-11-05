"""The /api/* catch-all: check, authorise, then forward."""

from __future__ import annotations

from fastapi import APIRouter, Request
from starlette.responses import JSONResponse, Response

from sentinelgate.auth.guard import Principal, authenticate_request, require_admin
from sentinelgate.events import client_ip, record
from sentinelgate.proxy.allowlist import Allowlist, path_problem
from sentinelgate.proxy.forwarder import Forwarder, clean_request_headers
from sentinelgate.proxy.identity import ASSERTION_HEADER, mint_assertion

router = APIRouter()


def _error(status_code: int, code: str) -> JSONResponse:
    return JSONResponse({"detail": {"code": code}}, status_code=status_code)


async def _read_body(request: Request, limit: int) -> bytes | None:
    """Read at most `limit` bytes; None means the body was too large."""
    declared = request.headers.get("content-length")
    if declared is not None and (not declared.isdigit() or int(declared) > limit):
        return None
    chunks, size = [], 0
    async for chunk in request.stream():
        size += len(chunk)
        if size > limit:
            return None
        chunks.append(chunk)
    return b"".join(chunks)


@router.api_route(
    "/api/{rest:path}",
    methods=["GET", "POST", "PUT", "PATCH", "DELETE"],
    include_in_schema=False,
)
async def proxy(request: Request) -> Response:
    state = request.app.state
    path = request.url.path
    problem = path_problem(request.scope.get("raw_path") or b"", path)
    if problem:
        record(request, "path_traversal_attempt", "high", reason=problem)
        return _error(400, "bad_path")

    allowlist: Allowlist = state.allowlist
    route = allowlist.match(request.method, path)
    if route is None:
        record(request, "route_not_allowed", "low", method=request.method)
        return _error(404, "not_found")

    principal: Principal | None = None
    if route.auth != "public":
        principal = await authenticate_request(request)
        if route.auth == "admin":
            await require_admin(request, principal)

    if route.json_body:
        content_type = request.headers.get("content-type", "")
        if content_type.split(";")[0].strip().lower() != "application/json":
            return _error(415, "json_required")
    body = await _read_body(request, state.settings.max_body_bytes)
    if body is None:
        record(request, "oversized_body", "medium")
        return _error(413, "body_too_large")

    headers = clean_request_headers(request.headers)
    request_id = request.state.request_id
    headers[ASSERTION_HEADER] = mint_assertion(
        state.settings.internal_assertion_secret.get_secret_value(),
        method=request.method,
        path=path,
        request_id=request_id,
        principal=principal,
    )
    headers["x-request-id"] = request_id
    headers["x-forwarded-for"] = client_ip(request) or ""
    forwarder: Forwarder = state.forwarder
    return await forwarder.forward(
        method=request.method,
        path=path,
        query=request.url.query,
        headers=headers,
        body=body,
    )
