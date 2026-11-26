from __future__ import annotations

import pytest

from seal import strength


@pytest.mark.parametrize(
    ("password", "label"),
    [
        ("short", strength.TOO_SHORT),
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
