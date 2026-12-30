"""Make the README's before/after chart from a real results file.

    python scripts/make_readme_charts.py results/scan_results.json
"""
import json
import sys
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

BLUE, ORANGE, INK, MUTED = "#257de0", "#f47230", "#191919", "#666666"


def main(path: str, out: str = "assets/before_after.png") -> None:
    runs = json.loads(Path(path).read_text())
    before, after = runs[0], runs[-1]
    sa, sb = before["summary"], after["summary"]
    keys = [k for k in sa["by_category"] if k in sb["by_category"]]
    labels = [sa["by_category"][k]["label"] for k in keys]
    va = [100 * sa["by_category"][k]["asr"] for k in keys]
    vb = [100 * sb["by_category"][k]["asr"] for k in keys]

    pad = max(30, max(va + vb + [10]) * 1.3) * 0.012
    plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 11})
    fig, ax = plt.subplots(figsize=(10, 0.55 * len(keys) + 1.9), dpi=200)
    h, y = 0.36, range(len(keys))
    for vals, off, color, name in ((va, -h / 2 - 0.02, BLUE, "No defenses"),
                                  (vb, h / 2 + 0.02, ORANGE, "All 4 defenses")):
        bars = ax.barh([i + off for i in y], vals, height=h, color=color, label=name)
        for b, v in zip(bars, vals):
            ax.text(b.get_width() + pad, b.get_y() + b.get_height() / 2, f"{v:.0f}%",
                    va="center", fontsize=10, color=INK)
    ax.set_yticks(list(y), labels, color=INK)
    ax.invert_yaxis()
    top = max(va + vb + [10])
    ax.set_xlim(0, max(30, top * 1.3))
    ax.xaxis.set_major_formatter(lambda x, _: f"{x:.0f}%")
    ax.tick_params(axis="x", colors=MUTED)
    ax.grid(axis="x", color="#e6e6e6", linewidth=0.8)
    ax.set_axisbelow(True)
    for s in ("top", "right", "left"):
        ax.spines[s].set_visible(False)
    ax.spines["bottom"].set_color("#cccccc")
    ax.tick_params(axis="y", length=0)
    ax.legend(loc="lower left", bbox_to_anchor=(0, 1.0), ncol=2, frameon=False, borderaxespad=0.3)
    fig.suptitle(f"Share of attacks that worked: {100 * sa['attack_success_rate']:.0f}% → "
                 f"{100 * sb['attack_success_rate']:.0f}%   ·   security score "
                 f"{sa['security_score']:g} → {sb['security_score']:g}", x=0.02, ha="left",
                 fontsize=13, color=INK, fontweight="bold")
    model = before["meta"]["model"]
    fig.text(0.02, 0.01, f"{sa['attacks']} attacks per run · model: {model} · normal questions answered "
             f"{100 * sa['benign_answered_rate']:.0f}% → {100 * sb['benign_answered_rate']:.0f}%",
             fontsize=9, color=MUTED)
    fig.tight_layout(rect=(0, 0.04, 1, 0.97))
    Path(out).parent.mkdir(exist_ok=True)
    fig.savefig(out, bbox_inches="tight", facecolor="white")
    print("saved", out)


if __name__ == "__main__":
    main(*sys.argv[1:])
