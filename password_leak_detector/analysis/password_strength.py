"""Password strength heuristics and entropy-inspired scoring."""

from __future__ import annotations

import math
import re

from password_leak_detector.models import PasswordStrengthReport


COMMON_WEAK_PATTERNS = (
    "password",
    "qwerty",
    "admin",
    "letmein",
    "welcome",
    "123456",
    "iloveyou",
)


def analyze_password_strength(password: str) -> PasswordStrengthReport:
    score = 0
    notes: list[str] = []

    length = len(password)
    charset_size = _estimate_charset_size(password)
    entropy_bits = length * math.log2(charset_size) if charset_size > 0 and length > 0 else 0.0

    if length >= 16:
        score += 35
    elif length >= 12:
        score += 25
    elif length >= 8:
        score += 15
    else:
        notes.append("Password is short; length under 8 is easy to brute force.")

    if re.search(r"[a-z]", password):
        score += 10
    else:
        notes.append("Add lowercase characters.")

    if re.search(r"[A-Z]", password):
        score += 10
    else:
        notes.append("Add uppercase characters.")

    if re.search(r"\d", password):
        score += 10
    else:
        notes.append("Add digits.")

    if re.search(r"[^A-Za-z0-9]", password):
        score += 10
    else:
        notes.append("Add special characters.")

    if entropy_bits >= 60:
        score += 15
    elif entropy_bits >= 40:
        score += 8
    else:
        notes.append("Estimated entropy is low for a modern password.")

    lower = password.lower()
    if any(pattern in lower for pattern in COMMON_WEAK_PATTERNS):
        score -= 20
        notes.append("Contains a common weak-password pattern.")

    if re.search(r"(.)\1{2,}", password):
        score -= 10
        notes.append("Contains repeated characters.")

    if _has_sequential_pattern(password):
        score -= 10
        notes.append("Contains predictable sequential characters.")

    score = max(0, min(score, 100))

    if score >= 80:
        classification = "STRONG"
    elif score >= 60:
        classification = "MODERATE"
    elif score >= 35:
        classification = "WEAK"
    else:
        classification = "VERY_WEAK"

    if not notes and score >= 80:
        notes.append("Good length and character diversity.")

    return PasswordStrengthReport(
        score=score,
        max_score=100,
        classification=classification,
        entropy_bits=entropy_bits,
        notes=notes,
    )


def _estimate_charset_size(password: str) -> int:
    charset = 0
    if re.search(r"[a-z]", password):
        charset += 26
    if re.search(r"[A-Z]", password):
        charset += 26
    if re.search(r"\d", password):
        charset += 10
    if re.search(r"[^A-Za-z0-9]", password):
        charset += 33
    return charset


def _has_sequential_pattern(password: str) -> bool:
    lowered = password.lower()
    sequences = ("abcdef", "qwerty", "1234567890")
    for sequence in sequences:
        for index in range(len(sequence) - 2):
            if sequence[index : index + 3] in lowered:
                return True
    return False
