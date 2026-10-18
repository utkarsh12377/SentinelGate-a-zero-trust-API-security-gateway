"""Which IP address is the client?

Behind Nginx every request arrives from 127.0.0.1, so the real client address has
to come from X-Forwarded-For. That header is trivially forged, so it is believed
only when BOTH are true:
  1. the TCP peer is a configured trusted proxy, and
  2. the request carries the edge secret that only Nginx knows.
Nginx overwrites X-Forwarded-For with $remote_addr, so it holds exactly one value.
Otherwise the TCP peer address is used. A local process talking to the gateway
port directly can therefore not pretend to be someone else.
"""

from __future__ import annotations

import hmac
import ipaddress
from functools import lru_cache

from starlette.datastructures import Headers
from starlette.types import Scope

EDGE_HEADER = "x-sentinelgate-edge"
UNKNOWN = "0.0.0.0"  # noqa: S104 - placeholder value, not a bind address


@lru_cache(maxsize=8)
def _networks(cidrs: tuple[str, ...]) -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
    return tuple(ipaddress.ip_network(c, strict=False) for c in cidrs)


def _parse_ip(value: str) -> str | None:
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        return None


def resolve_client_ip(scope: Scope, trusted_proxies: list[str], edge_secret: str) -> str:
    client = scope.get("client")
    peer = _parse_ip(client[0]) if client else None
    if peer is None:
        return UNKNOWN
    peer_ip = ipaddress.ip_address(peer)
    if not any(peer_ip in net for net in _networks(tuple(trusted_proxies))):
        return peer
    headers = Headers(scope=scope)
    presented = headers.get(EDGE_HEADER)
    if presented is None or not hmac.compare_digest(presented.encode(), edge_secret.encode()):
        return peer
    forwarded = headers.get("x-forwarded-for")
    if not forwarded:
        return peer
    return _parse_ip(forwarded.split(",")[-1]) or peer
