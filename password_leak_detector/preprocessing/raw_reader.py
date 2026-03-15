"""Streaming reader for the raw pwned password dataset."""

from __future__ import annotations

from pathlib import Path


def count_lines(path: Path) -> int:
    with path.open("r", encoding="utf-8") as handle:
        return sum(1 for _ in handle)


def iter_pwned_entries(path: Path):
    with path.open("r", encoding="utf-8") as handle:
        for line_number, raw_line in enumerate(handle, start=1):
            line = raw_line.strip()
            if not line:
                continue
            try:
                sha1_hash, count_text = line.split(":", 1)
                yield line_number, sha1_hash.upper(), int(count_text)
            except ValueError as exc:
                raise ValueError(f"Invalid dataset line {line_number}: {line}") from exc


def count_lines_limited(path: Path, max_records: int | None) -> int:
    if max_records is None:
        return count_lines(path)
    if max_records <= 0:
        raise ValueError("max_records must be positive when provided")

    with path.open("r", encoding="utf-8") as handle:
        count = 0
        for _ in handle:
            count += 1
            if count >= max_records:
                break
        return count
