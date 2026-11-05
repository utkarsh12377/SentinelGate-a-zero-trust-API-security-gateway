"""Route allowlist loaded from routes.toml, plus path hygiene checks."""

from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

AuthLevel = Literal["public", "user", "admin"]
_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE"}
_PARAM = re.compile(r"\{([a-z_][a-z0-9_]*)\}")
_SEGMENT = "[A-Za-z0-9_-]{1,64}"
_LITERAL = re.compile(r"[A-Za-z0-9_\-/]+")

DEFAULT_ROUTES_FILE = Path(__file__).with_name("routes.toml")


@dataclass(frozen=True)
class Route:
    method: str
    template: str
    auth: AuthLevel
    json_body: bool
    pattern: re.Pattern[str]


def _compile(template: str) -> re.Pattern[str]:
    if not template.startswith("/api/"):
        raise ValueError(f"route {template!r} must start with /api/")
    regex, pos = "", 0
    for match in _PARAM.finditer(template):
        literal = template[pos : match.start()]
        if literal and not _LITERAL.fullmatch(literal):
            raise ValueError(f"unsupported characters in route {template!r}")
        regex += re.escape(literal) + f"(?P<{match.group(1)}>{_SEGMENT})"
        pos = match.end()
    tail = template[pos:]
    if tail and not _LITERAL.fullmatch(tail):
        raise ValueError(f"unsupported characters in route {template!r}")
    return re.compile(regex + re.escape(tail))


class Allowlist:
    def __init__(self, routes: list[Route]) -> None:
        self.routes = routes

    @classmethod
    def load(cls, path: Path = DEFAULT_ROUTES_FILE) -> Allowlist:
        """Parse and validate the file; any mistake stops the gateway from starting."""
        data = tomllib.loads(path.read_text(encoding="utf-8"))
        routes = []
        for entry in data.get("route", []):
            method = str(entry["method"]).upper()
            if method not in _METHODS:
                raise ValueError(f"unsupported method {method!r}")
            auth = entry.get("auth", "user")
            if auth not in ("public", "user", "admin"):
                raise ValueError(f"unknown auth level {auth!r}")
            body = entry.get("body")
            if body not in (None, "json"):
                raise ValueError(f"unknown body type {body!r}")
            routes.append(
                Route(method, entry["path"], auth, body == "json", _compile(entry["path"]))
            )
        if not routes:
            raise ValueError("route allowlist is empty")
        return cls(routes)

    def match(self, method: str, path: str) -> Route | None:
        for route in self.routes:
            if route.method == method and route.pattern.fullmatch(path):
                return route
        return None


_ENCODED_TRICKS = (b"%2e", b"%2f", b"%5c", b"%00", b"%25")


def path_problem(raw_path: bytes, path: str) -> str | None:
    """Spot traversal and encoding tricks before any matching happens."""
    lowered = raw_path.lower()
    if any(trick in lowered for trick in _ENCODED_TRICKS):
        return "encoded_path_characters"
    if "\\" in path or "\x00" in path or "//" in path:
        return "malformed_path"
    if any(segment in ("..", ".") for segment in path.split("/")):
        return "path_traversal"
    return None
