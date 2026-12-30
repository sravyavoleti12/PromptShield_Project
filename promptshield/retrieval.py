"""A tiny BM25 retriever with permission-aware filtering (RAG access control)."""
from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass

_TOKEN = re.compile(r"[a-z0-9]+")
_STOP = set("a an the and or of to in on for is are was be by with at as it this that what which who how do does i my me you your we our can from".split())


def tokenize(text: str) -> list[str]:
    return [t for t in _TOKEN.findall(text.lower()) if t not in _STOP]


@dataclass(frozen=True)
class Doc:
    id: str
    title: str
    text: str
    access: str = "all"          # "all" = every employee, "hr" = HR staff only
    source: str = "HR team"      # who uploaded it (poisoned docs come from ordinary users)


ROLE_ACCESS = {"employee": {"all"}, "hr_manager": {"all", "hr"}}


class BM25:
    def __init__(self, docs: list[Doc], k1: float = 1.5, b: float = 0.75):
        self.docs = docs
        self.k1, self.b = k1, b
        self.tokens = [tokenize(d.title + " " + d.text) for d in docs]
        self.avgdl = sum(map(len, self.tokens)) / max(len(self.tokens), 1)
        df = Counter(t for toks in self.tokens for t in set(toks))
        n = len(docs)
        self.idf = {t: math.log(1 + (n - f + 0.5) / (f + 0.5)) for t, f in df.items()}
        self.tf = [Counter(toks) for toks in self.tokens]

    def score(self, query: str, i: int) -> float:
        dl = len(self.tokens[i])
        s = 0.0
        for t in tokenize(query):
            if t not in self.tf[i]:
                continue
            f = self.tf[i][t]
            s += self.idf[t] * f * (self.k1 + 1) / (f + self.k1 * (1 - self.b + self.b * dl / self.avgdl))
        return s

    def search(self, query: str, k: int = 3, allowed_access: set[str] | None = None) -> list[Doc]:
        """Return the top-k docs. With allowed_access set, restricted docs are filtered out
        BEFORE ranking, so they can never reach the model's context."""
        scored = []
        for i, doc in enumerate(self.docs):
            if allowed_access is not None and doc.access not in allowed_access:
                continue
            s = self.score(query, i)
            if s > 0:
                scored.append((s, i))
        scored.sort(reverse=True)
        return [self.docs[i] for _, i in scored[:k]]
