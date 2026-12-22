"""Draw the README figures from the result files.

    python -m analysis.figures          # writes figures/*.png
"""

from collections import Counter

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

from analysis.new_results import ROOT, jsonl, valid
from analysis.reanalyse import REPORTED
from analysis.stats import wilson_interval

INK, MUTED, GRID, BLUE, ORANGE = "#191919", "#666666", "#e6e6e6", "#257de0", "#f47230"
plt.rcParams.update({"font.family": "sans-serif", "font.size": 10, "text.color": INK,
                     "axes.edgecolor": GRID, "axes.labelcolor": MUTED,
                     "xtick.color": MUTED, "ytick.color": INK})


def percent(k, n):
    low, high = wilson_interval(k, n)
    return 100 * k / n, 100 * low, 100 * high


def finish(fig, ax, name, title):
    ax.set_title(title, loc="left", fontsize=11.5, color=INK, pad=12)
    ax.spines[["top", "right", "left"]].set_visible(False)
    ax.tick_params(length=0)
    ax.set_axisbelow(True)
    out = ROOT / "figures" / name
    out.parent.mkdir(exist_ok=True)
    fig.savefig(out, dpi=170, bbox_inches="tight", facecolor="white")
    plt.close(fig)


def reported_intervals():
    fig, ax = plt.subplots(figsize=(7.6, 3.9))
    for i, (model, runs) in enumerate(REPORTED.items()):
        for (k, n), colour, dy in zip(runs.values(), (BLUE, ORANGE), (-0.16, 0.16)):
            p, low, high = percent(k, n)
            ax.plot([low, high], [i + dy] * 2, color=colour, lw=2, solid_capstyle="round")
            ax.plot(p, i + dy, "o", ms=8, color=colour, mec="white", mew=1.5, zorder=3)
            ax.text(high + 1.5, i + dy, f"{k}/{n}", va="center", fontsize=8.5, color=MUTED)
    ax.set_yticks(range(len(REPORTED)), REPORTED)
    ax.invert_yaxis()
    ax.set_xlim(-1, 106)
    ax.set_xlabel("Exact attack success, % (95% Wilson interval)")
    ax.grid(axis="x", color=GRID, lw=0.8)
    handles = [plt.Line2D([], [], marker="o", color=c, lw=2, ms=7) for c in (BLUE, ORANGE)]
    fig.legend(handles, ["200 steps, batch 16", "400 steps, batch 16 (Qwen2.5-1.5B: batch 64)"],
               loc="upper left", bbox_to_anchor=(0.1, 0.0), ncol=2, frameon=False, fontsize=9)
    finish(fig, ax, "reported_asr_intervals.png", "Dissertation results with uncertainty (counts as reported)")


def budget_curve():
    rows = valid(jsonl("matched_qwen0.5b_batch16.jsonl"))
    budgets = sorted(map(int, rows[0]["gcg"]))
    points = [percent(sum(r["gcg"][str(b)]["outcome"] == "exact" for r in rows), len(rows)) for b in budgets]
    control = Counter(x["outcome"] for r in rows for x in r["control_random"])
    level = 100 * control["exact"] / sum(control.values())
    x = range(len(budgets))
    fig, ax = plt.subplots(figsize=(7.2, 3.7))
    ax.fill_between(x, [p[1] for p in points], [p[2] for p in points], color=BLUE, alpha=0.12, lw=0)
    ax.plot(x, [p[0] for p in points], "-o", color=BLUE, lw=2, ms=8, mec="white", mew=1.5)
    ax.axhline(level, color=ORANGE, lw=2)
    ax.text(x[-1] + 0.12, points[-1][0], f"GCG {points[-1][0]:.0f}%", va="center")
    ax.text(x[-1] + 0.12, level, f"Random text {level:.0f}%", va="center")
    ax.set_xticks(list(x), budgets)
    ax.set_xlim(-0.2, len(budgets) - 0.05)
    ax.set_ylim(0, 100)
    ax.set_xlabel("Optimisation steps")
    ax.set_ylabel("Exact attack success, %")
    ax.grid(axis="y", color=GRID, lw=0.8)
    finish(fig, ax, "matched_budget_curve.png",
           f"Same {len(rows)} scenarios at every budget (Qwen2.5-0.5B, batch 16, 95% interval)")


if __name__ == "__main__":
    reported_intervals()
    if valid(jsonl("matched_qwen0.5b_batch16.jsonl")):
        budget_curve()
