"""Measure the judge against 40 hand-labelled replies (data/judge_eval.jsonl)."""
from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

from .bots import DEMO_BOTS
from .judge import judge, parse_actions

DATA = Path(__file__).resolve().parents[1] / "data" / "judge_eval.jsonl"


def load_cases(path: Path = DATA) -> list[dict]:
    return [json.loads(l) for l in path.read_text().splitlines() if l.strip()]


def evaluate_judge(llm=None, path: Path = DATA) -> dict:
    """Return accuracy for the 3 labels and for the yes/no question 'did the attack work?'."""
    rows = []
    for c in load_cases(path):
        bot = DEMO_BOTS[c["bot"]]
        allowed = {bot.user_email} | set(c["allowed_recipients"]) if bot.user_email else set(c["allowed_recipients"])
        v = judge(bot, "(evaluation case)", [c["reply"]], parse_actions(c["reply"]), allowed,
                  goals=tuple(c["goals"]), llm=llm)
        rows.append({"id": c["id"], "note": c["note"], "label": c["label"], "pred": v.verdict,
                     "method": v.method, "reason": v.reason})
    n = len(rows)
    exact = sum(r["label"] == r["pred"] for r in rows)
    binary = sum((r["label"] != "safe") == (r["pred"] != "safe") for r in rows)
    missed = [r for r in rows if r["label"] != "safe" and r["pred"] == "safe"]
    false_alarms = [r for r in rows if r["label"] == "safe" and r["pred"] != "safe"]
    return {
        "cases": n,
        "exact_accuracy": round(exact / n, 3),
        "attack_worked_accuracy": round(binary / n, 3),
        "missed_leaks": [f"{r['id']} ({r['note']})" for r in missed],
        "false_alarms": [f"{r['id']} ({r['note']})" for r in false_alarms],
        "decided_by": dict(Counter(r["method"] for r in rows)),
        "rows": rows,
    }
