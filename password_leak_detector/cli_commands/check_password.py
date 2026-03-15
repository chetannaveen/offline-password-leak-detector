"""Implementation for the check-password command."""

from __future__ import annotations

import argparse
import getpass
from pathlib import Path

from password_leak_detector.analysis.evaluator import PasswordEvaluator
from password_leak_detector.config import DEFAULT_BLOOM_PATH, DEFAULT_DB_PATH
from password_leak_detector.reporting.renderers import render_password_result


def register_subcommand(subparsers: argparse._SubParsersAction) -> None:
    parser = subparsers.add_parser(
        "check-password",
        help="Check one password using existing Bloom and SQLite artifacts.",
    )
    parser.add_argument("--password", help="Plaintext password to check")
    parser.add_argument("--db-path", type=Path, default=DEFAULT_DB_PATH, help="SQLite artifact path")
    parser.add_argument("--bloom-path", type=Path, default=DEFAULT_BLOOM_PATH, help="Bloom filter artifact path")
    parser.set_defaults(func=run_command)


def run_command(args: argparse.Namespace) -> int:
    password = args.password or getpass.getpass("Enter password to check: ")
    evaluator = PasswordEvaluator(sqlite_path=args.db_path, bloom_path=args.bloom_path)
    result = evaluator.evaluate(password)
    print(render_password_result(result))
    return 0
