"""Small JOSE helpers shared by access-token and DPoP validation."""

from __future__ import annotations

import base64
import hashlib
import json
from typing import Any


class MalformedJose(ValueError):
    pass


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def unverified_header(token: str) -> dict[str, Any]:
    """Decode a compact JWS header without validating anything.

    Used only to *classify* a token before full verification; no decision to accept
    a token is ever based on this alone.
    """
    segments = token.split(".")
    if len(segments) != 3:
        raise MalformedJose("expected three segments")
    try:
        header = json.loads(base64.urlsafe_b64decode(segments[0] + "=" * (-len(segments[0]) % 4)))
    except ValueError:  # bad base64, bad UTF-8 and bad JSON are all ValueErrors
        raise MalformedJose("undecodable header") from None
    if not isinstance(header, dict):
        raise MalformedJose("header is not an object")
    return header


def access_token_hash(access_token: str) -> str:
    """DPoP `ath`: base64url(SHA-256(access token))."""
    return b64url(hashlib.sha256(access_token.encode("ascii")).digest())
