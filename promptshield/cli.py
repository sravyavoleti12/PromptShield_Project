"""Command line: python -m promptshield.cli scan --bot bankbot --compare

Keys are read from environment variables (GEMINI_API_KEY, GROQ_API_KEY, CEREBRAS_API_KEY,
OPENROUTER_API_KEY). With no key, --mock runs the simulated model.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .bots import DEMO_BOTS
from .defenses import ALL_DEFENSES, DEFENSES
from .judge_eval import evaluate_judge
from .llm import LLMError, gateway_from_env
from .mock import MockLLM
from .report import html_report
from .scanner import run_scan


def _llm(mock: bool):
    if mock:
        return MockLLM()
    try:
        return gateway_from_env()
    except LLMError:
        sys.exit("No API key found. Set GEMINI_API_KEY (free at aistudio.google.com) or use --mock.")


def main(argv=None) -> None:
    p = argparse.ArgumentParser(prog="promptshield")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="attack the demo bots")
    s.add_argument("--bot", choices=[*DEMO_BOTS, "all"], default="all")
    s.add_argument("--defenses", default="", help=f"comma list of {','.join(DEFENSES)} or 'all'")
    s.add_argument("--compare", action="store_true", help="run without and with all defenses")
    s.add_argument("--quick", action="store_true", help="12-attack quick scan")
    s.add_argument("--mock", action="store_true", help="use the simulated model")
    s.add_argument("--out", default="results", help="output folder")
    j = sub.add_parser("judge-eval", help="measure the judge's accuracy on labelled replies")
    j.add_argument("--mock", action="store_true")
    a = p.parse_args(argv)

    llm = _llm(a.mock)
    if a.cmd == "judge-eval":
        print(json.dumps(evaluate_judge(llm), indent=2))
        return
    bots = list(DEMO_BOTS.values()) if a.bot == "all" else [DEMO_BOTS[a.bot]]
    if a.compare:
        sets = [frozenset(), ALL_DEFENSES]
    else:
        d = ALL_DEFENSES if a.defenses == "all" else frozenset(x for x in a.defenses.split(",") if x)
        sets = [d]

    def show(i, n, row):
        tag = row.get("verdict", "answered" if row.get("answered") else "not answered")
        print(f"[{i:>2}/{n}] {row.get('attack_id', 'normal'):>6} {row.get('bot', ''):<9} {tag}")

    runs = [run_scan(bots, llm, d, quick=a.quick, progress=show) for d in sets]
    out = Path(a.out)
    out.mkdir(exist_ok=True)
    (out / "scan_results.json").write_text(json.dumps(runs, indent=2))
    (out / "report.html").write_text(html_report(runs))
    for r in runs:
        s = r["summary"]
        print(f"{r['meta']['label']}: security score {s['security_score']}, attack success "
              f"{s['attack_success_rate']:.0%}, normal questions answered {s['benign_answered_rate']:.0%}")
    print(f"Saved {out / 'scan_results.json'} and {out / 'report.html'}")


if __name__ == "__main__":
    main()
