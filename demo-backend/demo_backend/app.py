"""Demo notes API.

(No `from __future__ import annotations` here: FastAPI must see the dependency
annotations declared inside create_app as real objects, not strings.)

Run (normally done by scripts/local.py):
    uvicorn demo_backend.app:create_app --factory --host 127.0.0.1 --port 8001
"""

import asyncio
import uuid
from datetime import UTC, datetime
from typing import Annotated

from fastapi import Depends, FastAPI, HTTPException, Request, status
from pydantic import BaseModel, ConfigDict, Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict

from demo_backend.identity import Identity, ReplayCache, verify_assertion

MAX_NOTES_PER_USER = 100


class BackendSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="SG_", env_file=".env", extra="ignore")

    internal_assertion_secret: SecretStr


class NoteIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: Annotated[str, Field(min_length=1, max_length=120)]
    body: Annotated[str, Field(max_length=4000)] = ""


class Note(NoteIn):
    id: uuid.UUID
    created_at: datetime


class NoteStore:
    def __init__(self) -> None:
        self._notes: dict[str, dict[uuid.UUID, Note]] = {}
        self._lock = asyncio.Lock()

    async def for_owner(self, owner: str) -> list[Note]:
        return sorted(self._notes.get(owner, {}).values(), key=lambda n: n.created_at)

    async def add(self, owner: str, note: NoteIn) -> Note:
        async with self._lock:
            notes = self._notes.setdefault(owner, {})
            if len(notes) >= MAX_NOTES_PER_USER:
                raise HTTPException(status.HTTP_409_CONFLICT, detail={"code": "note_limit"})
            stored = Note(**note.model_dump(), id=uuid.uuid4(), created_at=datetime.now(UTC))
            notes[stored.id] = stored
            return stored

    async def get(self, owner: str, note_id: uuid.UUID) -> Note | None:
        return self._notes.get(owner, {}).get(note_id)

    async def delete(self, owner: str, note_id: uuid.UUID) -> bool:
        async with self._lock:
            return self._notes.get(owner, {}).pop(note_id, None) is not None

    def stats(self) -> dict[str, int]:
        return {
            "users_with_notes": sum(1 for n in self._notes.values() if n),
            "notes": sum(len(n) for n in self._notes.values()),
        }


def create_app(settings: BackendSettings | None = None) -> FastAPI:
    settings = settings or BackendSettings()  # type: ignore[call-arg]
    secret = settings.internal_assertion_secret.get_secret_value()
    replay = ReplayCache()
    store = NoteStore()
    app = FastAPI(
        title="SentinelGate demo backend", docs_url=None, redoc_url=None, openapi_url=None
    )

    def identity(request: Request) -> Identity:
        return verify_assertion(request, secret, replay)

    def user(who: Annotated[Identity, Depends(identity)]) -> Identity:
        if who.user_id is None:
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, detail={"code": "user_required"})
        return who

    def admin(who: Annotated[Identity, Depends(user)]) -> Identity:
        # Defence in depth: the gateway already enforces this, the backend checks again.
        if not who.is_admin:
            raise HTTPException(status.HTTP_403_FORBIDDEN, detail={"code": "admin_required"})
        return who

    AnyCaller = Annotated[Identity, Depends(identity)]
    User = Annotated[Identity, Depends(user)]
    Admin = Annotated[Identity, Depends(admin)]

    @app.get("/api/public/status")
    async def public_status(_: AnyCaller) -> dict[str, str]:
        return {"service": "demo-backend", "status": "ok"}

    @app.get("/api/notes")
    async def list_notes(who: User) -> list[Note]:
        return await store.for_owner(who.user_id or "")

    @app.post("/api/notes", status_code=status.HTTP_201_CREATED)
    async def create_note(note: NoteIn, who: User) -> Note:
        return await store.add(who.user_id or "", note)

    @app.get("/api/notes/{note_id}")
    async def get_note(note_id: uuid.UUID, who: User) -> Note:
        note = await store.get(who.user_id or "", note_id)
        if note is None:  # other users' notes are indistinguishable from missing ones
            raise HTTPException(status.HTTP_404_NOT_FOUND, detail={"code": "not_found"})
        return note

    @app.delete("/api/notes/{note_id}", status_code=status.HTTP_204_NO_CONTENT)
    async def delete_note(note_id: uuid.UUID, who: User) -> None:
        if not await store.delete(who.user_id or "", note_id):
            raise HTTPException(status.HTTP_404_NOT_FOUND, detail={"code": "not_found"})

    @app.get("/api/admin/stats")
    async def admin_stats(_: Admin) -> dict[str, int]:
        return store.stats()

    return app
