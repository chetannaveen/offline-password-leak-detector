"""Implementation for the build-index command."""

from __future__ import annotations

import argparse
from pathlib import Path

from password_leak_detector.config import (
    DEFAULT_BLOOM_PATH,
    DEFAULT_DB_PATH,
    DEFAULT_FALSE_POSITIVE_RATE,
    DEFAULT_INDEX_DIR,
    DEFAULT_METADATA_PATH,
    DEFAULT_PROGRESS_INTERVAL,
    DEFAULT_RAW_FILE,
)
from password_leak_detector.preprocessing.index_builder import build_index_artifacts


def register_subcommand(subparsers: argparse._SubParsersAction) -> None:
    parser = subparsers.add_parser(
        "build-index",
        help="Build SQLite and Bloom filter artifacts from the raw pwnedpasswords file.",
    )
    parser.add_argument(
        "--raw-file",
        "--file-path",
        dest="raw_file",
        type=Path,
        default=DEFAULT_RAW_FILE,
        help="Path to raw pwnedpasswords file",
    )
    parser.add_argument("--index-dir", type=Path, default=DEFAULT_INDEX_DIR, help="Directory for generated artifacts")
    parser.add_argument("--db-path", type=Path, default=DEFAULT_DB_PATH, help="SQLite artifact path")
    parser.add_argument("--bloom-path", type=Path, default=DEFAULT_BLOOM_PATH, help="Bloom filter artifact path")
    parser.add_argument(
        "--metadata-path",
        type=Path,
        default=DEFAULT_METADATA_PATH,
        help="Metadata JSON artifact path",
    )
    parser.add_argument(
        "--false-positive-rate",
        type=float,
        default=DEFAULT_FALSE_POSITIVE_RATE,
        help="Target Bloom filter false positive rate",
    )
    parser.add_argument(
        "--progress-interval",
        type=int,
        default=DEFAULT_PROGRESS_INTERVAL,
        help="Print progress every N records",
    )
    parser.add_argument(
        "--max-records",
        type=int,
        help="Optional limit for indexing only the first N records from the raw file",
    )
    parser.set_defaults(func=run_command)


def run_command(args: argparse.Namespace) -> int:
    metadata = build_index_artifacts(
        raw_file=args.raw_file,
        index_dir=args.index_dir,
        db_path=args.db_path,
        bloom_path=args.bloom_path,
        metadata_path=args.metadata_path,
        false_positive_rate=args.false_positive_rate,
        progress_interval=args.progress_interval,
        max_records=args.max_records,
        log=print,
    )
    print(f"Artifacts written to: {args.index_dir}")
    print(f"Indexed records: {metadata.record_count:,}")
    if metadata.partial_index:
        print("Partial index mode enabled. Results only cover the loaded subset of the dataset.")
    return 0
