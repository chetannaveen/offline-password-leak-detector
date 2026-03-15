"""Evaluator integration tests with small local artifacts."""

from __future__ import annotations

from pathlib import Path
import sys

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from password_leak_detector.analysis.evaluator import PasswordEvaluator
from password_leak_detector.preprocessing.index_builder import build_index_artifacts
from password_leak_detector.utils import sha1_upper_hex


def test_evaluator_flags_breached_password(tmp_path: Path) -> None:
    raw_file = tmp_path / "pwnedpasswords"
    raw_file.write_text(
        f"{sha1_upper_hex('password')}:1000\n{sha1_upper_hex('unique-pass')}:1\n",
        encoding="utf-8",
    )

    index_dir = tmp_path / "index"
    metadata = build_index_artifacts(
        raw_file=raw_file,
        index_dir=index_dir,
        db_path=index_dir / "index.sqlite3",
        bloom_path=index_dir / "index.bloom",
        metadata_path=index_dir / "metadata.json",
        false_positive_rate=0.01,
        progress_interval=1,
        max_records=None,
        log=lambda _: None,
    )
    evaluator = PasswordEvaluator(
        sqlite_path=Path(metadata.sqlite_path),
        bloom_path=Path(metadata.bloom_path),
    )

    breached = evaluator.evaluate("password", password_label="test-password")
    safe = evaluator.evaluate("not-in-dataset", password_label="test-safe")

    assert breached.breached is True
    assert breached.breach_count == 1000
    assert safe.breached is False


def test_partial_index_honors_max_records(tmp_path: Path) -> None:
    raw_file = tmp_path / "pwnedpasswords"
    raw_file.write_text(
        "\n".join(
            [
                f"{sha1_upper_hex('password')}:1000",
                f"{sha1_upper_hex('unique-pass')}:1",
                f"{sha1_upper_hex('third-pass')}:7",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    index_dir = tmp_path / "index"
    metadata = build_index_artifacts(
        raw_file=raw_file,
        index_dir=index_dir,
        db_path=index_dir / "index.sqlite3",
        bloom_path=index_dir / "index.bloom",
        metadata_path=index_dir / "metadata.json",
        false_positive_rate=0.01,
        progress_interval=1,
        max_records=2,
        log=lambda _: None,
    )
    evaluator = PasswordEvaluator(
        sqlite_path=Path(metadata.sqlite_path),
        bloom_path=Path(metadata.bloom_path),
    )

    included = evaluator.evaluate("password", password_label="included")
    excluded = evaluator.evaluate("third-pass", password_label="excluded")

    assert metadata.record_count == 2
    assert metadata.partial_index is True
    assert included.breached is True
    assert excluded.breached is False
