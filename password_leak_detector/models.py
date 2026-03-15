"""Shared dataclasses used across the project."""

from __future__ import annotations

from dataclasses import asdict, dataclass


@dataclass
class IndexMetadata:
    source_file: str
    sqlite_path: str
    bloom_path: str
    record_count: int
    max_records_requested: int | None
    partial_index: bool
    false_positive_rate: float
    bloom_bit_count: int
    bloom_hash_functions: int
    build_started_at: str
    build_finished_at: str

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


@dataclass
class PasswordStrengthReport:
    score: int
    max_score: int
    classification: str
    entropy_bits: float
    notes: list[str]

    def to_dict(self) -> dict[str, object]:
        return {
            "score": self.score,
            "max_score": self.max_score,
            "classification": self.classification,
            "entropy_bits": round(self.entropy_bits, 2),
            "notes": self.notes,
        }


@dataclass
class PasswordCheckResult:
    password_label: str
    sha1_hash: str
    breached: bool
    breach_count: int
    strength_score: int
    strength_classification: str
    entropy_bits: float
    overall_risk: str
    notes: list[str]

    def to_dict(self) -> dict[str, object]:
        return {
            "password_label": self.password_label,
            "sha1_hash": self.sha1_hash,
            "breached": self.breached,
            "breach_count": self.breach_count,
            "strength_score": self.strength_score,
            "strength_classification": self.strength_classification,
            "entropy_bits": round(self.entropy_bits, 2),
            "overall_risk": self.overall_risk,
            "notes": self.notes,
        }
