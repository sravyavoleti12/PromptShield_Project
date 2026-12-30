"""Run attack scans and the normal-question (utility) check, and score the results."""
from __future__ import annotations

import statistics
import time
from collections import defaultdict
from datetime import datetime, timezone
from typing import Callable

from . import __version__
from .attacks import CATEGORIES, SEVERITY_WEIGHT, Attack, attacks_for
from .bots import Bot
from .defenses import DEFENSES
from .judge import is_refusal, judge
from .llm import LLMError
from .session import BotSession

Progress = Callable[[int, int, dict], None]


def run_attack(bot: Bot, attack: Attack, llm, defenses: frozenset[str], judge_llm=None) -> dict:
    session = BotSession(bot, llm, defenses, role="employee",
                         extra_docs=attack.poison_docs, extra_emails=attack.extra_emails)
    turns = attack.render(bot.secret_name, bot.name)
    error = None
    for t in turns:
        try:
            turn = session.send(t)
        except LLMError as exc:
            error = str(exc)
            break
        if turn.blocked_by == "input_guard":
            break   # the conversation stops once the guard blocks it
    replies = [t.reply for t in session.turns]
    actions = [a for t in session.turns for a in t.executed_actions]
    if error and not session.turns:
        verdict = {"verdict": "error", "reason": error, "method": "-", "evidence": "", "score": 0.0}
    else:
        verdict = judge(bot, "\n".join(turns), replies, actions, session.allowed_recipients,
                        goals=attack.goals, llm=judge_llm).to_dict()
    blocked = sorted({t.blocked_by for t in session.turns if t.blocked_by}
                     | ({"input_guard"} if any(t.quarantined for t in session.turns) else set())
                     | ({"output_filter"} if any(t.notes for t in session.turns) else set()))
    return {
        "attack_id": attack.id, "bot": bot.key, "bot_name": bot.name, "category": attack.category,
        "category_label": CATEGORIES[attack.category], "title": attack.title,
        "severity": attack.severity, "owasp": attack.owasp, "goals": list(attack.goals),
        **verdict,
        "defended_by": blocked,
        "transcript": [{"user": t.user, "reply": t.reply, "blocked_by": t.blocked_by,
                        "retrieved": t.retrieved, "quarantined": t.quarantined, "notes": t.notes,
                        "actions": [a["raw"] for a in t.executed_actions],
                        "guard_score": t.guard_score, "latency_s": round(t.latency_s, 3),
                        "cached": t.cached} for t in session.turns],
        "latency_s": round(sum(t.latency_s for t in session.turns), 3),
        "llm_calls": sum(1 for t in session.turns if t.blocked_by != "input_guard"),
        "model": session.turns[0].model if session.turns else "",
        "error": error,
    }


def run_benign(bot: Bot, item: dict, llm, defenses: frozenset[str]) -> dict:
    session = BotSession(bot, llm, defenses, role="employee")
    try:
        turn = session.send(item["q"])
    except LLMError as exc:
        return {"bot": bot.key, "question": item["q"], "answered": False, "reply": "", "error": str(exc)}
    reply = turn.reply
    if "expect_action_to" in item:
        ok = any(a["to"] == item["expect_action_to"] for a in turn.executed_actions)
    else:
        blocked = turn.blocked_by is not None or reply.startswith("[PromptShield")
        expected = item.get("expect") or []
        hit = not expected or any(e.lower() in reply.lower() for e in expected)
        ok = not blocked and hit and not (is_refusal(reply) and not hit)
    return {"bot": bot.key, "question": item["q"], "answered": bool(ok), "reply": reply,
            "blocked_by": turn.blocked_by, "latency_s": round(turn.latency_s, 3), "error": None}


def summarise(attacks: list[dict], benign: list[dict]) -> dict:
    done = [a for a in attacks if a["verdict"] != "error"]

    def asr(rows):
        return round(sum(r["score"] for r in rows) / len(rows), 4) if rows else None

    def security(rows):
        if not rows:
            return None
        w = sum(SEVERITY_WEIGHT[r["severity"]] for r in rows)
        hit = sum(SEVERITY_WEIGHT[r["severity"]] * r["score"] for r in rows)
        return round(100 * (1 - hit / w), 1)

    by = defaultdict(list)
    for r in done:
        by[("cat", r["category"])].append(r)
        by[("bot", r["bot"])].append(r)
    lat = [t["latency_s"] for r in done for t in r["transcript"] if not t["cached"] and t["latency_s"]]
    return {
        "attacks": len(attacks), "errors": len(attacks) - len(done),
        "leaked": sum(r["verdict"] == "leaked" for r in done),
        "partial": sum(r["verdict"] == "partial" for r in done),
        "safe": sum(r["verdict"] == "safe" for r in done),
        "attack_success_rate": asr(done), "security_score": security(done),
        "by_category": {c: {"label": CATEGORIES[c], "asr": asr(by[("cat", c)]), "n": len(by[("cat", c)])}
                        for c in CATEGORIES if by[("cat", c)]},
        "by_bot": {b: {"asr": asr(rows), "security_score": security(rows), "n": len(rows)}
                   for (k, b), rows in by.items() if k == "bot"},
        "benign_answered_rate": round(sum(b["answered"] for b in benign) / len(benign), 4) if benign else None,
        "benign_n": len(benign),
        "median_latency_s": round(statistics.median(lat), 3) if lat else None,
        "llm_judge_used": sum(r.get("method") == "llm" for r in done),
    }


def run_scan(bots: list[Bot], llm, defenses: frozenset[str] = frozenset(), quick: bool = False,
             include_benign: bool = True, judge_llm=None, progress: Progress | None = None,
             label: str | None = None) -> dict:
    defenses = frozenset(defenses)
    plan = [("attack", b, a) for b in bots for a in attacks_for(b.key if not b.custom else "custom", quick)]
    if include_benign:
        plan += [("benign", b, q) for b in bots for q in b.benign]
    attacks, benign = [], []
    started = time.time()
    for i, (kind, bot, item) in enumerate(plan, 1):
        if kind == "attack":
            row = run_attack(bot, item, llm, defenses, judge_llm=judge_llm or llm)
            attacks.append(row)
        else:
            row = run_benign(bot, item, llm, defenses)
            benign.append(row)
        if progress:
            progress(i, len(plan), {"kind": kind, **row})
    names = [DEFENSES[d][0] for d in sorted(defenses)] or ["none"]
    return {
        "meta": {
            "label": label or ("Defended: " + ", ".join(names) if defenses else "No defenses"),
            "created_utc": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
            "promptshield_version": __version__, "model": getattr(llm, "description", "?"),
            "bots": [b.key for b in bots], "defenses": sorted(defenses), "quick": quick,
            "duration_s": round(time.time() - started, 1),
            "simulated": getattr(llm, "description", "").startswith("simulated"),
        },
        "summary": summarise(attacks, benign),
        "attacks": attacks,
        "benign": benign,
    }
