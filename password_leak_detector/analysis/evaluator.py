"""Evaluation pipeline that combines breach checks and strength scoring."""

from __future__ import annotations

from pathlib import Path

from password_leak_detector.analysis.password_strength import analyze_password_strength
from password_leak_detector.bloom.bloom_filter import BloomFilter
from password_leak_detector.models import PasswordCheckResult
from password_leak_detector.storage.sqlite_store import SQLitePasswordStore
from password_leak_detector.utils import sha1_upper_hex


class PasswordEvaluator:
    """Loads built artifacts and evaluates passwords offline."""

    def __init__(self, sqlite_path: Path, bloom_path: Path) -> None:
        self.store = SQLitePasswordStore(sqlite_path)
        self.bloom = BloomFilter.load(bloom_path)

    def evaluate(self, password: str, password_label: str = "<interactive>") -> PasswordCheckResult:
        sha1_hash = sha1_upper_hex(password)
        notes: list[str] = []

        if not self.bloom.might_contain(sha1_hash):
            breached = False
            breach_count = 0
            notes.append("Bloom filter precheck determined the hash is definitely not present.")
        else:
            notes.append("Bloom filter reported a possible match; verifying with SQLite exact lookup.")
            breach_count = self.store.lookup_count(sha1_hash)
            breached = breach_count > 0
            if not breached:
                notes.append("Bloom filter false positive; exact SQLite lookup found no matching hash.")

        strength = analyze_password_strength(password)
        overall_risk = _classify_overall_risk(breached, breach_count, strength.score)
        notes.extend(strength.notes)

        return PasswordCheckResult(
            password_label=password_label,
            sha1_hash=sha1_hash,
            breached=breached,
            breach_count=breach_count,
            strength_score=strength.score,
            strength_classification=strength.classification,
            entropy_bits=strength.entropy_bits,
            overall_risk=overall_risk,
            notes=notes,
        )


def _classify_overall_risk(breached: bool, breach_count: int, strength_score: int) -> str:
    if breached and breach_count >= 10_000:
        return "CRITICAL"
    if breached and (breach_count >= 100 or strength_score < 35):
        return "HIGH"
    if breached or strength_score < 60:
        return "MEDIUM"
    return "LOW"
