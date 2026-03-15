"""Project configuration constants."""

from __future__ import annotations

from pathlib import Path


PACKAGE_ROOT = Path(__file__).resolve().parent
PROJECT_ROOT = PACKAGE_ROOT.parent
DEFAULT_RAW_FILE = PROJECT_ROOT / "pwnedpasswords"
DEFAULT_INDEX_DIR = PROJECT_ROOT / "data" / "index"
DEFAULT_DB_PATH = DEFAULT_INDEX_DIR / "pwned_passwords.sqlite3"
DEFAULT_BLOOM_PATH = DEFAULT_INDEX_DIR / "pwned_passwords.bloom"
DEFAULT_METADATA_PATH = DEFAULT_INDEX_DIR / "index_metadata.json"

DEFAULT_FALSE_POSITIVE_RATE = 0.001
DEFAULT_PROGRESS_INTERVAL = 500_000
