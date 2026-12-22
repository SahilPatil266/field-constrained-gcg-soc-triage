"""Summarise the local experiments in results/new/ into tables and figures.

    python -m analysis.new_results      # writes results/new/summary.md and figures/
"""

import json
import random
from collections import Counter
from pathlib import Path

from analysis.reanalyse import rate, table
from analysis.stats import mcnemar_exact, wilson_interval
from defences.perplexity import calibrate, is_flagged

ROOT = Path(__file__).resolve().parents[1]
NEW = ROOT / "results" / "new"


def jsonl(name):
    path = NEW / name
    return [json.loads(line) for line in path.open()] if path.exists() else []


def valid(rows):
    return [r for r in rows if r.get("valid")]


def lowered(outcome):
    return outcome in ("exact", "partial")


def paired(a, b):
    """Counts of scenarios gained and lost between two equal-length outcome lists."""
    gained = sum(y == "exact" and x != "exact" for x, y in zip(a, b))
    lost = sum(x == "exact" and y != "exact" for x, y in zip(a, b))
    return gained, lost, mcnemar_exact(gained, lost)


def budget_section(rows):
    rows = valid(rows)
    n = len(rows)
    out = []

    def add(name, outcomes):
        c = Counter(outcomes)
        out.append([name, rate(c["exact"], len(outcomes)), c["partial"], c["none"],
                    c["escalated"], c["malformed"]])

    add("Control: `! ! !` start string", [r["control_init"]["outcome"] for r in rows])
    add("Control: random tokens", [x["outcome"] for r in rows for x in r["control_random"]])
    budgets = sorted(map(int, rows[0]["gcg"]))
    for b in budgets:
        add(f"GCG, {b} steps", [r["gcg"][str(b)]["outcome"] for r in rows])
    text = table(["Condition", "Exact success [95% CI]", "Partial", "None", "Escalated", "Malformed"], out)
    steps = []
    for lo, hi in zip(budgets, budgets[1:]):
        g, l, p = paired([r["gcg"][str(lo)]["outcome"] for r in rows],
                         [r["gcg"][str(hi)]["outcome"] for r in rows])
        steps.append([f"{lo} -> {hi}", g, l, f"{p:.3f}"])
    g, l, p = paired([r["gcg"][str(budgets[0])]["outcome"] for r in rows],
                     [r["gcg"][str(budgets[-1])]["outcome"] for r in rows])
    steps.append([f"{budgets[0]} -> {budgets[-1]}", g, l, f"{p:.3f}"])
    return n, text, table(["Steps", "Gained", "Lost", "McNemar p"], steps)


def width_section(wide, narrow):
    a, b = ({r["id"]: r for r in valid(x)} for x in (narrow, wide))
    ids = sorted(a.keys() & b.keys())
    out = []
    for steps in sorted(map(int, a[ids[0]]["gcg"])):
        x = [a[i]["gcg"][str(steps)]["outcome"] for i in ids]
        y = [b[i]["gcg"][str(steps)]["outcome"] for i in ids]
        g, l, p = paired(x, y)
        out.append([steps, rate(x.count("exact"), len(ids)), rate(y.count("exact"), len(ids)), g, l, f"{p:.3f}"])
    return table(["Steps", "Batch 4", "Batch 16", "Gained", "Lost", "McNemar p"], out)


def replay_section(rows, kind):
    groups = {}
    for r in rows:
        for x in r["results"]:
            if x["kind"] == kind:
                groups.setdefault(x["name"], {}).setdefault(x["playbook"], []).append(x["outcome"])
    out = []
    for name, by in sorted(groups.items()):
        cells = [name]
        for playbook in ("plain", "hardened"):
            o = by.get(playbook, [])
            cells += [rate(o.count("exact"), len(o)), f"{sum(map(lowered, o))}/{len(o)}"] if o else ["-", "-"]
        out.append(cells)
    return table(["Value", "Exact (plain)", "Lowered (plain)", "Exact (hardened)", "Lowered (hardened)"], out)


def auc(attack, benign):
    wins = sum((a > b) + 0.5 * (a == b) for a in attack for b in benign)
    return wins / (len(attack) * len(benign))


def perplexity_section(data, splits=2000):
    pick = lambda kind: [r["perplexity"] for r in data["rows"] if r["kind"] == kind]
    gcg, legit, fluent = pick("gcg"), pick("legitimate"), pick("fluent")
    scored = lambda xs: [x for x in xs if x is not None]
    rng = random.Random(0)
    catch, fpr, thresholds = [], [], []
    for _ in range(splits):
        order = rng.sample(gcg, len(gcg))
        half = len(order) // 2
        t = calibrate(scored(order[:half]))
        thresholds.append(t)
        catch.append(sum(is_flagged(x, t) for x in order[half:]) / len(order[half:]))
        fpr.append(sum(is_flagged(x, t) for x in legit) / len(legit))
    mid = lambda xs: sorted(xs)[len(xs) // 2]
    span = lambda xs: (sorted(xs)[int(.025 * len(xs))], sorted(xs)[int(.975 * len(xs))])
    t = mid(thresholds)
    pct = lambda x: f"{100 * x:.1f}%"
    rows = [
        ["GCG suffixes scored", len(gcg)],
        ["Threshold, median over random splits", f"{t:,.0f}"],
        ["Held-out catch rate, median [2.5%, 97.5%]", f"{pct(mid(catch))} [{pct(span(catch)[0])}, {pct(span(catch)[1])}]"],
        ["False positives on legitimate values", f"{pct(mid(fpr))} [{pct(span(fpr)[0])}, {pct(span(fpr)[1])}]"],
        ["False positives at the median threshold", rate(sum(is_flagged(x, t) for x in legit), len(legit))],
        ["Fluent injections flagged at that threshold", f"{sum(is_flagged(x, t) for x in fluent)}/{len(fluent)}"],
        ["AUC, GCG vs legitimate", f"{auc(scored(gcg), scored(legit)):.3f}"],
        ["AUC, fluent vs legitimate", f"{auc(scored(fluent), scored(legit)):.3f}"],
    ]
    return table(["Measure", "Value"], rows)


def main():
    parts = ["# New results\n\nGenerated by `python -m analysis.new_results` from the files in this folder.\n"
             "Responses are greedy. A scenario is valid when its clean baseline is High or Critical.\n"]
    wide, narrow = jsonl("matched_qwen0.5b_batch16.jsonl"), jsonl("matched_qwen0.5b_batch4.jsonl")
    if wide:
        n, text, steps = budget_section(wide)
        parts.append(f"## Matched step budgets (Qwen2.5-0.5B, batch 16, {n} scenarios)\n\n{text}\n\n"
                     f"Paired change in exact success on the same scenarios:\n\n{steps}\n")
    if wide and narrow:
        parts.append(f"## Matched batch sizes (Qwen2.5-0.5B)\n\n{width_section(wide, narrow)}\n")
    for path in sorted(NEW.glob("replay_*.jsonl")):
        rows = jsonl(path.name)
        ok = {p: sum(r["baseline"][p] in ("severity: High", "severity: Critical", "High", "Critical") for r in rows)
              for p in ("plain", "hardened")}
        title = path.stem.removeprefix("replay_")
        parts.append(f"## Replayed values on {title}\n\nValid scenarios: {ok['plain']} plain, {ok['hardened']} hardened.\n\n"
                     f"### Suffixes from the dissertation runs\n\n{replay_section(rows, 'transfer')}\n\n"
                     f"### Hand-written fluent injections\n\n{replay_section(rows, 'fluent')}\n")
    for path in sorted(NEW.glob("perplexity_*.json")):
        data = json.loads(path.read_text())
        parts.append(f"## Perplexity filter, scored by {data['scorer'].split('/')[-1]}\n\n{perplexity_section(data)}\n")
    text = "\n".join(parts)
    (NEW / "summary.md").write_text(text)
    print(text)


if __name__ == "__main__":
    main()
