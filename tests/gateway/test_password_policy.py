"""Unit tests for the NIST SP 800-63B style password policy."""

from __future__ import annotations

import pytest

from sentinelgate.auth.policy import MAX_LENGTH, MIN_LENGTH, check_password


def test_strong_passphrase_is_accepted() -> None:
    assert check_password("correct-horse-battery-staple-42", "alice") == []


def test_spaces_and_unicode_are_allowed() -> None:
    assert check_password("tea time at 4 in Pune ☕ please", "alice") == []


@pytest.mark.parametrize("length", [1, MIN_LENGTH - 1])
def test_too_short(length: int) -> None:
    problems = check_password("x7Kq9mPz2RtY"[:length], "alice")
    assert any("at least" in p for p in problems)


def test_too_long() -> None:
    assert check_password("a1b2c3d4e5" * 13, "alice") == [
        f"must be at most {MAX_LENGTH} characters long"
    ]


@pytest.mark.parametrize("password", ["password1234", "PASSWORD1234", "qwertyuiop123"])
def test_breached_passwords_are_rejected_case_insensitively(password: str) -> None:
    problems = check_password(password, "alice")
    assert "appears in a list of breached or commonly used passwords" in problems


def test_username_inside_password_is_rejected() -> None:
    problems = check_password("my-name-is-Alice-and-more", "alice")
    assert "must not contain your username" in problems


def test_service_name_is_rejected() -> None:
    assert "must not contain the service name" in check_password("ilove-sentinelgate!!", "bob")


@pytest.mark.parametrize("password", ["aaaaaaaaaaaaaaa", "abababababababab", "1212121212121"])
def test_repetitive_passwords_are_rejected(password: str) -> None:
    assert any("different characters" in p for p in check_password(password, "bob"))


@pytest.mark.parametrize("password", ["abcdefghijklmn", "zyxwvutsrqponm", "3456789:;<=>?"])
def test_sequences_are_rejected(password: str) -> None:
    assert "must not be a simple sequence of characters" in check_password(password, "bob")


def test_fullwidth_characters_are_normalised_before_blocklist_lookup() -> None:
    # Full-width forms (U+FF01..U+FF5E) look different but NFKC maps them back to ASCII.
    fullwidth = "".join(chr(ord(c) + 0xFEE0) for c in "password1234")
    assert fullwidth != "password1234"
    problems = check_password(fullwidth, "bob")
    assert "appears in a list of breached or commonly used passwords" in problems
