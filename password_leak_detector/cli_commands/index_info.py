"""Implementation for the index-info command."""

from __future__ import annotations

import argparse
from pathlib import Path

from password_leak_detector.config import DEFAULT_METADATA_PATH
from password_leak_detector.models import IndexMetadata
from password_leak_detector.reporting.renderers import render_index_info
from password_leak_detector.utils import read_json


def register_subcommand(subparsers: argparse._SubParsersAction) -> None:
    parser = subparsers.add_parser(
        "index-info",
        help="Display metadata about the built SQLite and Bloom artifacts.",
    )
    parser.add_argument(
        "--metadata-path",
        type=Path,
        default=DEFAULT_METADATA_PATH,
        help="Metadata JSON path",
    )
    parser.set_defaults(func=run_command)


def run_command(args: argparse.Namespace) -> int:
    payload = read_json(args.metadata_path)
    metadata = IndexMetadata(**payload)
    sqlite_size = Path(metadata.sqlite_path).stat().st_size
    bloom_size = Path(metadata.bloom_path).stat().st_size
    print(render_index_info(metadata, sqlite_size_bytes=sqlite_size, bloom_size_bytes=bloom_size))
    return 0
