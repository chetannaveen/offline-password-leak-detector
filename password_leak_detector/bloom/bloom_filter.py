"""Bloom filter implementation backed by a bytearray artifact."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import math
from pathlib import Path
import struct


MAGIC = b"PLDBLOOM1"
HEADER_FORMAT = ">QId"
HEADER_SIZE = len(MAGIC) + struct.calcsize(HEADER_FORMAT)


@dataclass
class BloomFilterConfig:
    expected_items: int
    false_positive_rate: float
    bit_count: int
    hash_count: int


class BloomFilter:
    """Simple Bloom filter with double hashing."""

    def __init__(self, bit_count: int, hash_count: int, false_positive_rate: float) -> None:
        if bit_count <= 0:
            raise ValueError("bit_count must be positive")
        if hash_count <= 0:
            raise ValueError("hash_count must be positive")
        self.bit_count = bit_count
        self.hash_count = hash_count
        self.false_positive_rate = false_positive_rate
        self._bits = bytearray((bit_count + 7) // 8)

    @classmethod
    def create(cls, expected_items: int, false_positive_rate: float) -> "BloomFilter":
        if expected_items <= 0:
            raise ValueError("expected_items must be positive")
        if not 0 < false_positive_rate < 1:
            raise ValueError("false_positive_rate must be between 0 and 1")

        bit_count = math.ceil(
            -(expected_items * math.log(false_positive_rate)) / (math.log(2) ** 2)
        )
        hash_count = max(1, round((bit_count / expected_items) * math.log(2)))
        return cls(bit_count=bit_count, hash_count=hash_count, false_positive_rate=false_positive_rate)

    def add(self, value: str) -> None:
        for index in self._hash_indexes(value):
            self._set_bit(index)

    def might_contain(self, value: str) -> bool:
        return all(self._get_bit(index) for index in self._hash_indexes(value))

    def save(self, path: Path) -> None:
        header = MAGIC + struct.pack(
            HEADER_FORMAT,
            self.bit_count,
            self.hash_count,
            self.false_positive_rate,
        )
        path.write_bytes(header + bytes(self._bits))

    @classmethod
    def load(cls, path: Path) -> "BloomFilter":
        raw = path.read_bytes()
        if len(raw) < HEADER_SIZE:
            raise ValueError("Bloom filter artifact is too small")
        magic = raw[: len(MAGIC)]
        if magic != MAGIC:
            raise ValueError("Invalid Bloom filter artifact header")
        bit_count, hash_count, false_positive_rate = struct.unpack(
            HEADER_FORMAT,
            raw[len(MAGIC) : HEADER_SIZE],
        )
        bloom = cls(
            bit_count=int(bit_count),
            hash_count=int(hash_count),
            false_positive_rate=float(false_positive_rate),
        )
        bloom._bits = bytearray(raw[HEADER_SIZE:])
        expected_length = (bloom.bit_count + 7) // 8
        if len(bloom._bits) != expected_length:
            raise ValueError("Bloom filter bit array length does not match metadata")
        return bloom

    def _hash_indexes(self, value: str) -> list[int]:
        data = value.encode("utf-8")
        digest1 = hashlib.sha1(data).digest()
        digest2 = hashlib.sha256(data).digest()
        h1 = int.from_bytes(digest1, "big")
        h2 = int.from_bytes(digest2, "big")
        return [((h1 + i * h2) % self.bit_count) for i in range(self.hash_count)]

    def _set_bit(self, index: int) -> None:
        byte_index = index // 8
        bit_index = index % 8
        self._bits[byte_index] |= 1 << bit_index

    def _get_bit(self, index: int) -> bool:
        byte_index = index // 8
        bit_index = index % 8
        return bool(self._bits[byte_index] & (1 << bit_index))
