"""Output rendering for terminal and CSV export."""

from __future__ import annotations

import csv
from pathlib import Path

from password_leak_detector.models import IndexMetadata, PasswordCheckResult
from password_leak_detector.utils import human_size


def render_password_result(result: PasswordCheckResult) -> str:
    lines = [
        "=" * 64,
        "OFFLINE PASSWORD LEAK DETECTOR",
        "=" * 64,
        f"Password Label: {result.password_label}",
        f"SHA1: {result.sha1_hash}",
        f"Breached: {'YES' if result.breached else 'NO'}",
        f"Breach Count: {result.breach_count:,}",
        f"Strength Score: {result.strength_score}/100 ({result.strength_classification})",
        f"Entropy Estimate: {result.entropy_bits:.2f} bits",
        f"Overall Risk: {result.overall_risk}",
        "Notes:",
    ]
    lines.extend(f"- {note}" for note in result.notes)
    lines.append("=" * 64)
    return "\n".join(lines)


def render_batch_summary(results: list[PasswordCheckResult]) -> str:
    total = len(results)
    breached = sum(1 for item in results if item.breached)
    critical = sum(1 for item in results if item.overall_risk == "CRITICAL")
    high = sum(1 for item in results if item.overall_risk == "HIGH")
    medium = sum(1 for item in results if item.overall_risk == "MEDIUM")
    low = sum(1 for item in results if item.overall_risk == "LOW")
    return "\n".join(
        [
            "=" * 64,
            "BATCH SCAN SUMMARY",
            "=" * 64,
            f"Passwords Scanned: {total}",
            f"Breached Passwords: {breached}",
            f"Critical Risk: {critical}",
            f"High Risk: {high}",
            f"Medium Risk: {medium}",
            f"Low Risk: {low}",
            "=" * 64,
        ]
    )


def export_results_csv(results: list[PasswordCheckResult], output_path: Path) -> None:
    with output_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(
            handle,
            fieldnames=[
                "password_label",
                "sha1_hash",
                "breached",
                "breach_count",
                "strength_score",
                "strength_classification",
                "entropy_bits",
                "overall_risk",
                "notes",
            ],
        )
        writer.writeheader()
        for result in results:
            payload = result.to_dict()
            payload["notes"] = " | ".join(result.notes)
            writer.writerow(payload)


def render_index_info(
    metadata: IndexMetadata,
    sqlite_size_bytes: int,
    bloom_size_bytes: int,
) -> str:
    return "\n".join(
        [
            "=" * 64,
            "INDEX INFORMATION",
            "=" * 64,
            f"Records Indexed: {metadata.record_count:,}",
            f"Partial Index: {'YES' if metadata.partial_index else 'NO'}",
            f"Max Records Requested: {metadata.max_records_requested if metadata.max_records_requested is not None else 'FULL_DATASET'}",
            f"SQLite DB Path: {metadata.sqlite_path}",
            f"SQLite DB Size: {human_size(sqlite_size_bytes)}",
            f"Bloom Filter Path: {metadata.bloom_path}",
            f"Bloom Filter Size: {human_size(bloom_size_bytes)}",
            f"Bloom Bits: {metadata.bloom_bit_count:,}",
            f"Bloom Hash Functions: {metadata.bloom_hash_functions}",
            f"Estimated False Positive Rate: {metadata.false_positive_rate}",
            f"Build Started At: {metadata.build_started_at}",
            f"Build Finished At: {metadata.build_finished_at}",
            "=" * 64,
        ]
    )
