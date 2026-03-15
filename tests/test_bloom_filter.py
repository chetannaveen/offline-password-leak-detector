"""Bloom filter tests."""

from __future__ import annotations

from pathlib import Path
import sys

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from password_leak_detector.bloom.bloom_filter import BloomFilter


def test_bloom_filter_round_trip(tmp_path: Path) -> None:
    bloom = BloomFilter.create(expected_items=100, false_positive_rate=0.01)
    bloom.add("ABCDEF")
    bloom.add("123456")
    path = tmp_path / "test.bloom"
    bloom.save(path)

    restored = BloomFilter.load(path)
    assert restored.might_contain("ABCDEF")
    assert restored.might_contain("123456")
