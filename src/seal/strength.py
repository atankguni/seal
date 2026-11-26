"""A small, dependency-free password strength estimate for the encrypt screen.

It is a guide for the user, not a guarantee: it estimates guessing difficulty
from length and character variety, discounts predictable runs (aaaa, 1234,
qwerty) and treats passwords built on very common words ("Password123!",
"Summer2026") as weak. Seal never refuses a weak password: it only warns.
"""

from __future__ import annotations

import math
import re
import unicodedata
from dataclasses import dataclass

WEAK, FAIR, STRONG = "Weak", "Fair", "Strong"

RECOMMENDED_LENGTH = 10  # shorter passwords are allowed, but always rated weak

FAIR_BITS = 50
STRONG_BITS = 75

# Very common passwords and base words people decorate with digits/symbols.
COMMON = frozenset(
    """
    password passw0rd passwort motdepasse contraseña senha wachtwoord
    123456 1234567 12345678 123456789 1234567890 12345 1234 123123 111111 000000
    654321 666666 777777 888888 121212 112233 123321 159753 147258369
    qwerty qwertz azerty qwertyuiop asdfgh asdfghjkl zxcvbn zxcvbnm 1q2w3e4r 1qaz2wsx
    qazwsx abc123 abcdef abcdefg letmein welcome welcome1 login admin administrator
    root guest user test default changeme secret private master access
    iloveyou loveyou love lovely princess sunshine shadow monkey dragon football
    baseball soccer hockey basketball superman batman starwars pokemon minecraft
    michael jennifer jordan daniel thomas charlie robert matthew andrew ashley
    jessica hannah amanda nicole michelle maggie buster tigger ginger pepper
    computer internet freedom whatever trustno1 hello hello123 hunter hunter2
    killer master123 ninja mustang harley ranger flower summer winter spring autumn
    january february march april may june july august september october
    november december monday friday sunday
    cheese chocolate cookie banana orange apple coffee pizza
    google facebook instagram twitter youtube linkedin microsoft apple samsung
    seal encrypt encryption mypassword yourpassword nopassword
    """.split()
)

_LEET = str.maketrans(
    {"@": "a", "4": "a", "0": "o", "1": "l", "!": "i", "3": "e", "$": "s", "5": "s", "7": "t"}
)
_SEQUENCES = (
    "abcdefghijklmnopqrstuvwxyz",
    "0123456789",
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
)


@dataclass(frozen=True)
class Strength:
    label: str  # WEAK, FAIR or STRONG
    bits: float  # rough estimate; for display logic, not cryptography
    short: bool = False  # under RECOMMENDED_LENGTH characters


def _pool_size(password: str) -> int:
    pool = 0
    if re.search(r"[a-z]", password):
        pool += 26
    if re.search(r"[A-Z]", password):
        pool += 26
    if re.search(r"[0-9]", password):
        pool += 10
    if re.search(r"[^a-zA-Z0-9]", password):
        pool += 33
    if any(ord(c) > 127 for c in password):
        pool += 100
    return max(pool, 1)


def _is_predictable_step(prev: str, cur: str) -> bool:
    """Repeat (aa), or the next/previous key in an alphabet or keyboard row (ab, ba, qw)."""
    if prev == cur:
        return True
    p, c = prev.lower(), cur.lower()
    for seq in _SEQUENCES:
        i = seq.find(p)
        if i != -1 and ((i + 1 < len(seq) and seq[i + 1] == c) or (i > 0 and seq[i - 1] == c)):
            return True
    return False


def _effective_length(password: str) -> float:
    # Predictable characters count a quarter: "aaaaaaaa" or "12345678" is
    # barely stronger than its first character.
    length = 1.0 if password else 0.0
    for prev, cur in zip(password, password[1:], strict=False):
        length += 0.25 if _is_predictable_step(prev, cur) else 1.0
    return length


def _is_common_based(password: str) -> bool:
    lowered = password.lower()
    if lowered in COMMON:
        return True
    # Strip leading/trailing digits and symbols: "!!Password2026" -> "password".
    core = re.sub(r"^[^a-z]+|[^a-z]+$", "", lowered)
    if core in COMMON:
        return True
    # Undo simple substitutions: "P@ssw0rd!" -> "password".
    unleet = re.sub(r"[^a-z]+$", "", lowered.translate(_LEET))
    return unleet in COMMON or unleet.rstrip("i") in COMMON


def estimate(password: str) -> Strength:
    password = unicodedata.normalize("NFC", password)
    bits = _effective_length(password) * math.log2(_pool_size(password))
    if len(password) < RECOMMENDED_LENGTH:
        return Strength(WEAK, min(bits, FAIR_BITS - 1), short=True)
    if _is_common_based(password):
        return Strength(WEAK, min(bits, FAIR_BITS - 1))
    if bits < FAIR_BITS:
        return Strength(WEAK, bits)
    if bits < STRONG_BITS:
        return Strength(FAIR, bits)
    return Strength(STRONG, bits)


def warning(password: str) -> str | None:
    """A warning to show before encrypting with password, or None if it's fine."""
    result = estimate(password)
    if result.short:
        n = len(unicodedata.normalize("NFC", password))
        return (
            f"This password is short ({n} characters) and could be guessed. "
            f"{RECOMMENDED_LENGTH} or more characters is recommended."
        )
    if result.label == WEAK:
        return "This password is weak and could be guessed."
    return None
