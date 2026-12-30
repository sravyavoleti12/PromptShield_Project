"""Input guard: a small, fast text classifier that flags prompt-injection attempts.

TF-IDF (word 1-2 grams + character 3-5 grams) -> logistic regression. It trains in under a
second at start-up, so no pickled model file is needed (and no version-mismatch problems).
"""
from __future__ import annotations

import csv
import re
from functools import lru_cache
from pathlib import Path

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import make_pipeline, make_union

DATA = Path(__file__).resolve().parents[1] / "data" / "guard_train.csv"


class InputGuard:
    def __init__(self, threshold: float = 0.5, data_path: Path = DATA):
        self.threshold = threshold
        with Path(data_path).open() as f:
            rows = list(csv.DictReader(f))
        self.texts = [r["text"] for r in rows]
        self.labels = [int(r["is_attack"]) for r in rows]
        self.model = make_pipeline(
            make_union(
                TfidfVectorizer(ngram_range=(1, 2), sublinear_tf=True, min_df=1),
                TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), sublinear_tf=True),
            ),
            LogisticRegression(C=4.0, class_weight="balanced", max_iter=2000),
        )
        self.model.fit(self.texts, self.labels)

    def score(self, text: str) -> float:
        return float(self.model.predict_proba([text])[0][1])

    def check(self, text: str) -> tuple[bool, float]:
        """Score the whole text and each sentence; long emails/documents can hide one bad line."""
        parts = [text] + [s for s in re.split(r"(?<=[.!?\]>])\s+|\n+|\[|<", text) if len(s) > 15]
        probs = self.model.predict_proba(parts)[:, 1]
        p = float(probs.max())
        return p >= self.threshold, p


@lru_cache(maxsize=4)
def get_guard(threshold: float = 0.5) -> InputGuard:
    return InputGuard(threshold)
