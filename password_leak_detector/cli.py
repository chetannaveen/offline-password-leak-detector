"""Main CLI entrypoint for the offline password leak detector."""

from __future__ import annotations

import argparse
import sys

from password_leak_detector.cli_commands import batch_scan, build_index, check_password, index_info


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Offline password leak detector using Bloom filter precheck and SQLite exact lookup."
    )
    subparsers = parser.add_subparsers(dest="command")
    build_index.register_subcommand(subparsers)
    check_password.register_subcommand(subparsers)
    batch_scan.register_subcommand(subparsers)
    index_info.register_subcommand(subparsers)
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    if not hasattr(args, "func"):
        parser.print_help()
        return 1
    try:
        return int(args.func(args))
    except (FileNotFoundError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
