"""Password policy based on NIST SP 800-63B.

- Length: at least 12 characters (NIST's floor is 8; 12 is a stronger default),
  at most 128. Every Unicode character counts as one; spaces are allowed.
- No composition rules ("must contain a symbol"): NIST advises against them.
- Reject passwords found in breach corpora (offline list, see data/).
- Reject context-specific choices: the username or the service name.
- Reject trivially repetitive or sequential strings.
"""

from __future__ import annotations

import itertools
import unicodedata
from functools import lru_cache
from pathlib import Path

MIN_LENGTH = 12
MAX_LENGTH = 128
MIN_DISTINCT_CHARACTERS = 5
SERVICE_WORDS = ("sentinelgate",)

_BLOCKLIST_PATH = Path(__file__).parent / "data" / "common-passwords.txt"


def normalise(value: str) -> str:
    return unicodedata.normalize("NFKC", value).casefold()


@lru_cache(maxsize=1)
def _blocklist() -> frozenset[str]:
    with _BLOCKLIST_PATH.open(encoding="utf-8") as fh:
        return frozenset(line.rstrip("\n") for line in fh if line.strip() and line[0] != "#")


def _is_sequence(value: str) -> bool:
    """'abcdefghijkl', '123456789012'... or the same run descending."""
    steps = {ord(b) - ord(a) for a, b in itertools.pairwise(value)}
    return steps in ({1}, {-1})


def check_password(password: str, username: str = "") -> list[str]:
    """Return a list of human-readable problems; an empty list means the password is OK."""
    problems: list[str] = []
    if len(password) < MIN_LENGTH:
        problems.append(f"must be at least {MIN_LENGTH} characters long")
    if len(password) > MAX_LENGTH:
        problems.append(f"must be at most {MAX_LENGTH} characters long")
        return problems

    value = normalise(password)
    if value in _blocklist():
        problems.append("appears in a list of breached or commonly used passwords")
    if len(username) >= 3 and normalise(username) in value:
        problems.append("must not contain your username")
    if any(word in value for word in SERVICE_WORDS):
        problems.append("must not contain the service name")
    if len(set(value)) < MIN_DISTINCT_CHARACTERS:
        problems.append(f"must use at least {MIN_DISTINCT_CHARACTERS} different characters")
    elif _is_sequence(value):
        problems.append("must not be a simple sequence of characters")
    return problems
