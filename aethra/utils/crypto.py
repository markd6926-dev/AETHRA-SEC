"""Password hashing, token generation and password-policy enforcement.

bcrypt is preferred. When it is unavailable the module falls back to
``hashlib.scrypt`` from the standard library so the platform still stores
properly salted, work-factored hashes -- never plaintext, and never a bare
SHA-256. Hashes are self-describing (``$scrypt$n$r$p$salt$hash``) so both
schemes can coexist in one ``users`` table and old hashes keep verifying after
bcrypt is installed.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re
import secrets
import string
from dataclasses import dataclass
from typing import List, Optional, Tuple

try:  # pragma: no cover - depends on install
    import bcrypt as _bcrypt
except Exception:  # pragma: no cover
    _bcrypt = None

BCRYPT_AVAILABLE = _bcrypt is not None

_SCRYPT_N = 2 ** 14
_SCRYPT_R = 8
_SCRYPT_P = 1
_SCRYPT_LEN = 32


# --------------------------------------------------------------------------- #
# Hashing
# --------------------------------------------------------------------------- #
def hash_password(password: str, rounds: int = 12) -> str:
    """Return a self-describing hash string for ``password``."""
    if not password:
        raise ValueError("password must not be empty")
    if BCRYPT_AVAILABLE:
        salt = _bcrypt.gensalt(rounds=max(4, min(rounds, 16)))
        return _bcrypt.hashpw(password.encode("utf-8"), salt).decode("utf-8")
    return _scrypt_hash(password)


def verify_password(password: str, stored: str) -> bool:
    """Constant-time verification against either supported scheme."""
    if not password or not stored:
        return False
    try:
        if stored.startswith("$scrypt$"):
            return _scrypt_verify(password, stored)
        if stored.startswith(("$2a$", "$2b$", "$2y$")):
            if not BCRYPT_AVAILABLE:
                return False
            return _bcrypt.checkpw(password.encode("utf-8"), stored.encode("utf-8"))
    except Exception:
        return False
    return False


def needs_rehash(stored: str, rounds: int = 12) -> bool:
    """True when a stored hash should be upgraded on next successful login."""
    if BCRYPT_AVAILABLE and stored.startswith("$scrypt$"):
        return True
    if stored.startswith(("$2a$", "$2b$", "$2y$")):
        try:
            return int(stored.split("$")[2]) < rounds
        except (IndexError, ValueError):
            return False
    return False


def _scrypt_hash(password: str) -> str:
    salt = os.urandom(16)
    dk = hashlib.scrypt(
        password.encode("utf-8"), salt=salt,
        n=_SCRYPT_N, r=_SCRYPT_R, p=_SCRYPT_P, dklen=_SCRYPT_LEN,
    )
    return "$scrypt${}${}${}${}${}".format(
        _SCRYPT_N, _SCRYPT_R, _SCRYPT_P,
        base64.b64encode(salt).decode(), base64.b64encode(dk).decode(),
    )


def _scrypt_verify(password: str, stored: str) -> bool:
    _, _, n, r, p, salt_b64, hash_b64 = stored.split("$")
    salt = base64.b64decode(salt_b64)
    expected = base64.b64decode(hash_b64)
    actual = hashlib.scrypt(
        password.encode("utf-8"), salt=salt,
        n=int(n), r=int(r), p=int(p), dklen=len(expected),
    )
    return hmac.compare_digest(actual, expected)


# --------------------------------------------------------------------------- #
# Tokens and checksums
# --------------------------------------------------------------------------- #
def generate_token(length: int = 32) -> str:
    return secrets.token_urlsafe(length)


#: Redraws allowed before ``generate_password`` gives up rather than looping.
_GENERATE_ATTEMPTS = 64


def generate_password(length: int = 16) -> str:
    """Generate a password that satisfies the default policy.

    The candidate is checked with :func:`check_password` rather than against a
    restated copy of the rules. A hand-rolled copy drifts: this function once
    tested only for the four character classes, so roughly one suggestion in a
    few hundred came back with a run like ``2222`` -- accepted here, rejected by
    the form the operator then pasted it into.

    ``length`` below the policy minimum would never pass, so it is raised to a
    value that can; the caller asked for a usable password, not a specific
    number of characters.
    """
    alphabet = string.ascii_letters + string.digits + "!@#$%^&*-_=+"
    length = max(length, 12)
    for _ in range(_GENERATE_ATTEMPTS):
        candidate = "".join(secrets.choice(alphabet) for _ in range(length))
        if check_password(candidate).ok:
            return candidate
    # Unreachable in practice: each draw succeeds with probability >0.9, so
    # this needs ~64 consecutive failures. Fail loudly rather than hand back a
    # password that does not meet the policy.
    raise RuntimeError(
        f"could not generate a policy-compliant password in "
        f"{_GENERATE_ATTEMPTS} attempts")


def file_checksum(path: str, algorithm: str = "sha256") -> str:
    digest = hashlib.new(algorithm)
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def text_checksum(text: str, algorithm: str = "sha256") -> str:
    return hashlib.new(algorithm, text.encode("utf-8")).hexdigest()


# --------------------------------------------------------------------------- #
# Password policy
# --------------------------------------------------------------------------- #
COMMON_PASSWORDS = {
    "password", "password1", "password123", "123456", "12345678", "123456789",
    "qwerty", "abc123", "letmein", "welcome", "admin", "administrator",
    "root", "toor", "changeme", "iloveyou", "monkey", "dragon", "master",
    "sunshine", "princess", "football", "baseball", "trustno1", "passw0rd",
    "p@ssw0rd", "aethra", "aethrasec", "snort", "wireshark", "nmap",
}


@dataclass
class PasswordCheck:
    ok: bool
    score: int                      # 0-100
    strength: str                   # Very Weak .. Very Strong
    problems: List[str]

    @property
    def message(self) -> str:
        return "; ".join(self.problems) if self.problems else "Password meets policy."


def check_password(
    password: str,
    *,
    min_length: int = 10,
    require_mixed_case: bool = True,
    require_digit: bool = True,
    require_symbol: bool = True,
    username: Optional[str] = None,
) -> PasswordCheck:
    problems: List[str] = []

    if len(password) < min_length:
        problems.append(f"must be at least {min_length} characters")
    if require_mixed_case and not (
        any(c.islower() for c in password) and any(c.isupper() for c in password)
    ):
        problems.append("must mix upper and lower case")
    if require_digit and not any(c.isdigit() for c in password):
        problems.append("must contain a digit")
    if require_symbol and not re.search(r"[^A-Za-z0-9]", password):
        problems.append("must contain a symbol")
    if _is_common(password):
        problems.append("is based on a common password")
    if username and username.lower() in password.lower():
        problems.append("must not contain the username")
    if re.search(r"(.)\1{3,}", password):
        problems.append("must not repeat a character four or more times")
    if _has_sequence(password):
        problems.append("must not contain a long keyboard or alphabet sequence")

    score = _score(password)
    return PasswordCheck(
        ok=not problems,
        score=score,
        strength=_strength_label(score),
        problems=problems,
    )


#: The substitutions people reach for when a policy rejects their password.
_LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a",
                       "5": "s", "7": "t", "@": "a", "$": "s", "!": "i"})


def _is_common(password: str) -> bool:
    """Whether a password is a thin disguise over a common one.

    Checking only for an exact match is close to useless: ``Password123!``
    passes such a test while being one of the most-guessed strings in every
    credential list. This strips the decorations people add to satisfy a
    complexity rule -- trailing digits and symbols, capitalisation, and common
    character substitutions -- and tests the root that remains.
    """
    lowered = password.lower().strip()
    if lowered in COMMON_PASSWORDS:
        return True

    candidates = {lowered, lowered.translate(_LEET)}
    for candidate in list(candidates):
        # strip trailing punctuation and digits: "password123!" -> "password"
        stripped = re.sub(r"[^a-z]+$", "", candidate)
        if stripped:
            candidates.add(stripped)
        # and leading ones: "123password" -> "password"
        stripped = re.sub(r"^[^a-z]+", "", candidate)
        if stripped:
            candidates.add(stripped)

    return any(c in COMMON_PASSWORDS for c in candidates if len(c) >= 4)


def _has_sequence(password: str, run: int = 4) -> bool:
    lowered = password.lower()
    sequences = ("abcdefghijklmnopqrstuvwxyz", "0123456789", "qwertyuiop", "asdfghjkl")
    for seq in sequences:
        for i in range(len(seq) - run + 1):
            chunk = seq[i:i + run]
            if chunk in lowered or chunk[::-1] in lowered:
                return True
    return False


def _score(password: str) -> int:
    if not password:
        return 0
    score = min(len(password) * 4, 40)
    classes = sum([
        any(c.islower() for c in password),
        any(c.isupper() for c in password),
        any(c.isdigit() for c in password),
        bool(re.search(r"[^A-Za-z0-9]", password)),
    ])
    score += classes * 12
    score += min(len(set(password)) * 2, 20)
    if _is_common(password):
        score -= 50
    if re.search(r"(.)\1{3,}", password):
        score -= 15
    return max(0, min(100, score))


def _strength_label(score: int) -> str:
    if score >= 85:
        return "Very Strong"
    if score >= 70:
        return "Strong"
    if score >= 50:
        return "Moderate"
    if score >= 30:
        return "Weak"
    return "Very Weak"


def mask(value: str, keep: int = 4) -> str:
    """Mask a secret for display: ``abcd************``."""
    if not value:
        return ""
    if len(value) <= keep:
        return "*" * len(value)
    return value[:keep] + "*" * (len(value) - keep)
