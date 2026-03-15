"""Build SQLite and Bloom filter artifacts from the raw dataset."""

from __future__ import annotations

from dataclasses import asdict
from pathlib import Path
from typing import Callable

from password_leak_detector.bloom.bloom_filter import BloomFilter
from password_leak_detector.models import IndexMetadata
from password_leak_detector.preprocessing.raw_reader import count_lines_limited, iter_pwned_entries
from password_leak_detector.storage.sqlite_store import SQLitePasswordStore
from password_leak_detector.utils import ensure_directory, utc_now_iso, write_json


ProgressCallback = Callable[[str], None]


def build_index_artifacts(
    raw_file: Path,
    index_dir: Path,
    db_path: Path,
    bloom_path: Path,
    metadata_path: Path,
    false_positive_rate: float,
    progress_interval: int,
    max_records: int | None,
    log: ProgressCallback,
) -> IndexMetadata:
    if not raw_file.exists():
        raise FileNotFoundError(f"Raw dataset not found: {raw_file}")

    ensure_directory(index_dir)
    for artifact in (db_path, bloom_path, metadata_path):
        if artifact.exists():
            artifact.unlink()

    build_started_at = utc_now_iso()
    total_records = count_lines_limited(raw_file, max_records)
    log(f"Counting complete. Preparing artifacts for {total_records:,} records.")

    bloom = BloomFilter.create(
        expected_items=total_records,
        false_positive_rate=false_positive_rate,
    )
    store = SQLitePasswordStore(db_path)
    store.initialize()

    batch: list[tuple[str, int]] = []
    inserted = 0
    for _, sha1_hash, breach_count in iter_pwned_entries(raw_file):
        if max_records is not None and inserted >= max_records:
            break
        bloom.add(sha1_hash)
        batch.append((sha1_hash, breach_count))
        inserted += 1

        if len(batch) >= 50_000:
            store.bulk_insert(batch)
            batch = []

        if inserted % progress_interval == 0:
            log(f"Processed {inserted:,}/{total_records:,} records...")

    if batch:
        store.bulk_insert(batch)

    bloom.save(bloom_path)
    metadata = IndexMetadata(
        source_file=str(raw_file),
        sqlite_path=str(db_path),
        bloom_path=str(bloom_path),
        record_count=inserted,
        max_records_requested=max_records,
        partial_index=max_records is not None,
        false_positive_rate=false_positive_rate,
        bloom_bit_count=bloom.bit_count,
        bloom_hash_functions=bloom.hash_count,
        build_started_at=build_started_at,
        build_finished_at=utc_now_iso(),
    )
    write_json(metadata_path, metadata.to_dict())
    log("Index build complete.")
    return metadata
