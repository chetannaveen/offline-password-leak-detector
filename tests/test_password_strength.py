"""Password strength scoring tests."""

from __future__ import annotations

from pathlib import Path
import sys

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from password_leak_detector.analysis.password_strength import analyze_password_strength


def test_strong_password_scores_higher() -> None:
    weak = analyze_password_strength("password123")
    strong = analyze_password_strength("Y7!qP2#Lm9@vT4$z")
    assert strong.score > weak.score
    assert strong.classification in {"STRONG", "MODERATE"}
