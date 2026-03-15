"""SQLite-backed exact lookup storage for pwned password hashes."""

from __future__ import annotations

from pathlib import Path
import sqlite3


class SQLitePasswordStore:
    """Exact SHA-1 hash lookup against a local SQLite database."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path

    def connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(str(self.db_path))
        connection.execute("PRAGMA journal_mode = WAL")
        connection.execute("PRAGMA synchronous = NORMAL")
        return connection

    def initialize(self) -> None:
        with self.connect() as connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS pwned_passwords (
                    sha1_hash TEXT PRIMARY KEY,
                    breach_count INTEGER NOT NULL
                )
                """
            )
            connection.execute(
                "CREATE INDEX IF NOT EXISTS idx_pwned_passwords_sha1_hash ON pwned_passwords(sha1_hash)"
            )
            connection.commit()

    def bulk_insert(self, rows: list[tuple[str, int]]) -> None:
        with self.connect() as connection:
            connection.executemany(
                "INSERT OR REPLACE INTO pwned_passwords(sha1_hash, breach_count) VALUES (?, ?)",
                rows,
            )
            connection.commit()

    def lookup_count(self, sha1_hash: str) -> int:
        with self.connect() as connection:
            cursor = connection.execute(
                "SELECT breach_count FROM pwned_passwords WHERE sha1_hash = ?",
                (sha1_hash,),
            )
            row = cursor.fetchone()
        return int(row[0]) if row else 0

    def count_rows(self) -> int:
        with self.connect() as connection:
            cursor = connection.execute("SELECT COUNT(*) FROM pwned_passwords")
            row = cursor.fetchone()
        return int(row[0]) if row else 0
