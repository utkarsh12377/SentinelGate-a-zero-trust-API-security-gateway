"""Rebuild gateway/sentinelgate/auth/data/common-passwords.txt from SecLists.

Only entries that are at least MIN_LENGTH characters long are kept, because the
password policy already rejects anything shorter. Entries are NFKC-normalised
and case-folded so the policy check is case-insensitive.

Usage:  python scripts/build_password_blocklist.py
"""

from __future__ import annotations

import sys
import unicodedata
import urllib.request
from pathlib import Path

MIN_LENGTH = 12
MAX_LENGTH = 128
BASE = (
    "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Passwords/Common-Credentials/"
)
SOURCES = (
    "xato-net-10-million-passwords-1000000.txt",
    "100k-most-used-passwords-NCSC.txt",
)
OUT = Path(__file__).resolve().parent.parent / "gateway/sentinelgate/auth/data/common-passwords.txt"


def fetch(name: str) -> str:
    with urllib.request.urlopen(BASE + name, timeout=120) as resp:  # noqa: S310 (fixed https URL)
        return resp.read().decode("utf-8", "ignore")


def main() -> int:
    words: set[str] = set()
    for name in SOURCES:
        for raw in fetch(name).splitlines():
            word = unicodedata.normalize("NFKC", raw.strip()).casefold()
            if MIN_LENGTH <= len(word) <= MAX_LENGTH and word.isprintable():
                words.add(word)
    header = [
        "# Breached/common passwords with length >= 12, NFKC-normalised and case-folded.",
        "# Source: SecLists (MIT License, Copyright (c) 2018 Daniel Miessler),",
        *(f"#   Passwords/Common-Credentials/{name}" for name in SOURCES),
        "# Regenerate with: python scripts/build_password_blocklist.py",
    ]
    OUT.write_text("\n".join(header + sorted(words)) + "\n", encoding="utf-8", newline="\n")
    print(f"wrote {len(words)} entries to {OUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
