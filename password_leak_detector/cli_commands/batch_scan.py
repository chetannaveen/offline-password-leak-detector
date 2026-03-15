"""Implementation for the batch-scan command."""

from __future__ import annotations

import argparse
import csv
from pathlib import Path

from password_leak_detector.analysis.evaluator import PasswordEvaluator
from password_leak_detector.config import DEFAULT_BLOOM_PATH, DEFAULT_DB_PATH
from password_leak_detector.reporting.renderers import export_results_csv, render_batch_summary


def register_subcommand(subparsers: argparse._SubParsersAction) -> None:
    parser = subparsers.add_parser(
        "batch-scan",
        help="Scan multiple passwords from a text file or CSV using existing artifacts.",
    )
    parser.add_argument("--input-file", type=Path, required=True, help="Path to input text file or CSV")
    parser.add_argument(
        "--password-column",
        default="password",
        help="CSV column name containing plaintext passwords",
    )
    parser.add_argument(
        "--label-column",
        default="label",
        help="Optional CSV column to use as a display label",
    )
    parser.add_argument("--export-csv", type=Path, help="Optional path to export results as CSV")
    parser.add_argument("--db-path", type=Path, default=DEFAULT_DB_PATH, help="SQLite artifact path")
    parser.add_argument("--bloom-path", type=Path, default=DEFAULT_BLOOM_PATH, help="Bloom filter artifact path")
    parser.set_defaults(func=run_command)


def run_command(args: argparse.Namespace) -> int:
    evaluator = PasswordEvaluator(sqlite_path=args.db_path, bloom_path=args.bloom_path)
    rows = _load_password_rows(args.input_file, args.password_column, args.label_column)
    results = [
        evaluator.evaluate(password=row["password"], password_label=row["label"])
        for row in rows
    ]
    print(render_batch_summary(results))
    if args.export_csv:
        export_results_csv(results, args.export_csv)
        print(f"CSV results exported to: {args.export_csv}")
    return 0


def _load_password_rows(
    input_file: Path,
    password_column: str,
    label_column: str,
) -> list[dict[str, str]]:
    if not input_file.exists():
        raise FileNotFoundError(f"Input file not found: {input_file}")

    if input_file.suffix.lower() == ".csv":
        with input_file.open("r", encoding="utf-8", newline="") as handle:
            reader = csv.DictReader(handle)
            if password_column not in reader.fieldnames:
                raise ValueError(f"CSV is missing required password column '{password_column}'")
            rows = []
            for index, row in enumerate(reader, start=1):
                rows.append(
                    {
                        "label": row.get(label_column) or f"row-{index}",
                        "password": row[password_column],
                    }
                )
            return rows

    with input_file.open("r", encoding="utf-8") as handle:
        return [
            {"label": f"line-{index}", "password": line.rstrip("\n")}
            for index, line in enumerate(handle, start=1)
            if line.strip()
        ]
