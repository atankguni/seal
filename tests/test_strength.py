from __future__ import annotations

import pytest

from seal import strength


@pytest.mark.parametrize(
    ("password", "label"),
    [
        ("short", strength.WEAK),
        ("x7#Kp2!vQ", strength.WEAK),  # varied, but under 10 characters
        ("password123", strength.WEAK),
        ("Password2026!", strength.WEAK),
        ("P@ssw0rd!!!", strength.WEAK),
        ("Summer2026!!", strength.WEAK),
        ("aaaaaaaaaaaaaaaa", strength.WEAK),
        ("1234567890", strength.WEAK),
        ("qwertyuiopasdf", strength.WEAK),
        ("Tr0ub4dor&3x", strength.FAIR),
        ("correct horse battery staple", strength.STRONG),
        ("x7#Kp2!vQm9$Lz", strength.STRONG),
    ],
)
def test_strength_labels(password: str, label: str) -> None:
    assert strength.estimate(password).label == label


def test_short_passwords_are_flagged() -> None:
    assert strength.estimate("abc").short
    assert not strength.estimate("correct horse battery staple").short


def test_warnings() -> None:
    assert strength.warning("x7#Kp2") == (
        "This password is short (6 characters) and could be guessed. "
        "10 or more characters is recommended."
    )
    assert strength.warning("Password2026!") == "This password is weak and could be guessed."
    assert strength.warning("Tr0ub4dor&3x") is None
    assert strength.warning("correct horse battery staple") is None
