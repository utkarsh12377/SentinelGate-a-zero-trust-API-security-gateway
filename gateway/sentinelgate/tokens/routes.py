"""Public key discovery (JWKS)."""

from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from sentinelgate.tokens.keys import KeyRing

router = APIRouter(tags=["keys"])


@router.get("/.well-known/jwks.json")
async def jwks(request: Request) -> JSONResponse:
    """Public halves of the active and recently rotated signing keys."""
    keyring: KeyRing = request.app.state.keyring
    return JSONResponse(await keyring.jwks(), headers={"Cache-Control": "public, max-age=300"})
