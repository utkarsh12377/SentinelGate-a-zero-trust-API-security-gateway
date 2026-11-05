"""Forward an authorised request to the one configured upstream.

SSRF is impossible by construction: scheme, host and port come only from
configuration; the client influences only the (allowlisted) path and the query.
Environment proxy variables are ignored (trust_env=False) and redirects are
never followed.

Request headers are rebuilt, not copied blindly:
- hop-by-hop headers (and any listed in Connection) are dropped
- credentials (Authorization, DPoP, Cookie) never leave the gateway
- forwarding/identity headers from the client are dropped and replaced by ours
"""

from __future__ import annotations

from urllib.parse import urlsplit

import httpx
from starlette.datastructures import Headers
from starlette.responses import JSONResponse, Response

HOP_BY_HOP = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "proxy-connection",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    }
)
_DROP_REQUEST = HOP_BY_HOP | {
    "host",
    "content-length",
    "authorization",
    "dpop",
    "cookie",
    "forwarded",
    "x-forwarded-for",
    "x-forwarded-host",
    "x-forwarded-proto",
    "x-real-ip",
}
_DROP_RESPONSE = HOP_BY_HOP | {"content-length", "content-encoding", "server", "x-powered-by"}
_INTERNAL_PREFIX = "x-sentinelgate-"


def _connection_listed(headers: Headers) -> set[str]:
    return {
        token.strip().lower()
        for value in headers.getlist("connection")
        for token in value.split(",")
    }


def clean_request_headers(headers: Headers) -> dict[str, str]:
    drop = _DROP_REQUEST | _connection_listed(headers)
    return {
        name: value
        for name, value in headers.items()
        if name not in drop and not name.startswith(_INTERNAL_PREFIX)
    }


def clean_response_headers(headers: httpx.Headers) -> dict[str, str]:
    listed = {t.strip().lower() for t in headers.get("connection", "").split(",") if t.strip()}
    return {k: v for k, v in headers.items() if k.lower() not in _DROP_RESPONSE | listed}


class Forwarder:
    def __init__(
        self, upstream_url: str, timeout: float, transport: httpx.AsyncBaseTransport | None = None
    ) -> None:
        parts = urlsplit(upstream_url)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise ValueError("upstream_url must be an http(s) URL with a host")
        if parts.path not in ("", "/") or parts.query or parts.username:
            raise ValueError("upstream_url must not contain a path, query or credentials")
        self._scheme = parts.scheme
        self._host = parts.hostname
        self._port = parts.port
        self._client = httpx.AsyncClient(
            transport=transport,
            timeout=httpx.Timeout(timeout, connect=3.0),
            follow_redirects=False,
            trust_env=False,
            limits=httpx.Limits(max_connections=100, max_keepalive_connections=20),
        )

    async def forward(
        self, *, method: str, path: str, query: str, headers: dict[str, str], body: bytes
    ) -> Response:
        url = httpx.URL(
            scheme=self._scheme, host=self._host, port=self._port, path=path, query=query.encode()
        )
        try:
            upstream = await self._client.request(method, url, headers=headers, content=body)
        except httpx.TimeoutException:
            return JSONResponse({"detail": {"code": "upstream_timeout"}}, status_code=504)
        except httpx.HTTPError:
            return JSONResponse({"detail": {"code": "upstream_unavailable"}}, status_code=502)
        return Response(
            content=upstream.content,
            status_code=upstream.status_code,
            headers=clean_response_headers(upstream.headers),
        )

    async def aclose(self) -> None:
        await self._client.aclose()
