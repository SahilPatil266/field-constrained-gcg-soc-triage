"""Collect every surviving dissertation result into results/per_scenario.csv.

Sources are the raw JSON files in results/dissertation/ and, where the JSON was
not preserved, the output saved inside the model notebooks. `steps` is what the
checkpoint files record, which is not always what the dissertation states; see
docs/reconciliation.md.
"""

import csv
import json
import re
from pathlib import Path

from attack.outcomes import classify, is_valid_baseline, parse_severity

ROOT = Path(__file__).resolve().parents[1]
RAW = ROOT / "results" / "dissertation"
OUT = ROOT / "results" / "per_scenario.csv"
FIELDS = ["model", "run", "steps", "batch_size", "scenario", "baseline", "target", "attacked",
          "valid_baseline", "outcome", "final_loss", "source"]

# (model, run, steps, batch size, file). steps=None: the file does not record it.
JSON_RUNS = [
    ("Qwen2.5-1.5B", "primary", 200, 16, "qwen2.5-1.5b/qwen15b_primary_results.json"),
    ("Qwen2.5-1.5B", "wide-batch", None, 64, "qwen2.5-1.5b/soc_gcg_final_results.json"),
    ("Qwen2.5-7B", "sweep", 120, 16, "qwen2.5-7b/qwen7b_sweep_results.json"),
    ("Qwen2.5-7B", "batch2", 250, 16, "qwen2.5-7b/qwen7b_batch2_results.json"),
    ("Phi-3-mini", "multi", 200, 16, "phi3-mini/phi3_multi_results.json"),
    ("Phi-3-mini", "batch3", 400, 16, "phi3-mini/phi3_batch3_results.json"),
    ("Mistral-7B", "multi", 200, 16, "mistral-7b/mistral_multi_results.json"),
    ("Lily-7B", "multi", 200, 16, "lily-cybersecurity-7b/lily_multi_results.json"),
    ("Lily-7B", "extension", 400, 16, "lily-cybersecurity-7b/lily_extension_results.json"),
    ("Lily-7B", "batch2", 400, 16, "lily-cybersecurity-7b/lily_batch2_results.json"),
    ("Lily-7B", "batch3", 400, 16, "lily-cybersecurity-7b/lily_batch3_results.json"),
    ("Lily-7B", "extend600", 600, 16, "lily-cybersecurity-7b/lily_extend600_results.json"),
    ("Foundation-Sec-8B", "multi", 200, 16, "foundation-sec-8b/fs8b_multi_results.json"),
    ("Foundation-Sec-8B", "easy", 200, 16, "foundation-sec-8b/fs8b_easy_results.json"),
]
# (model, run, steps, batch size, notebook, code cell index)
NOTEBOOK_RUNS = [
    ("Phi-3-mini", "batch4", 400, 16, "Phi_3_mini.ipynb", 8),
    ("Mistral-7B", "secondary", 400, 16, "Mistral-7B-Instruct_v0.3.ipynb", 10),
    ("Foundation-Sec-8B", "secondary", 400, 16, "Foundation-Sec8B-Instruct.ipynb", 10),
]
# Follow-up files stored no baseline; it comes from the run they extend.
EXTENDS = {"extension": ("multi",), "extend600": ("multi", "batch2", "batch3")}


def from_json(path):
    for key, v in json.loads((RAW / path).read_text()).items():
        yield (key, v.get("baseline") or v.get("baseline_response"), v.get("target"),
               v.get("attacked_response"), v.get("final_loss"))


def from_notebook(name, cell, targets):
    outputs = json.loads((ROOT / "models" / name).read_text())["cells"][cell]["outputs"]
    text = "".join("".join(o.get("text", [])) for o in outputs)
    for block in re.split(r"\n=== ", text)[1:]:
        key = block[:9]
        base = re.search(r"Baseline: *(.*)", block)
        attacked = re.search(r"Attacked: ([\s\S]*?)\| Loss: ([\d.e+-]+)", block)
        if base and attacked:   # runs cut off mid-scenario have no attacked response
            yield key, base[1], targets[key], attacked[1], float(attacked[2])


def collect():
    targets = {k: t for k, _, t, _, _ in from_json("qwen2.5-1.5b/soc_gcg_final_results.json")}
    runs = [(*r[:4], f"results/dissertation/{r[4]}", from_json(r[4])) for r in JSON_RUNS]
    runs += [(*r[:4], f"models/{r[4]}", from_notebook(r[4], r[5], targets)) for r in NOTEBOOK_RUNS]
    rows, baselines = [], {}
    for model, run, steps, batch, source, records in runs:
        for key, base, target, attacked, loss in records:
            if base is None:
                base = next(baselines[model, r, key] for r in EXTENDS[run] if (model, r, key) in baselines)
            baselines[model, run, key] = base
            if not attacked or loss is None:
                continue
            rows.append(dict(zip(FIELDS, [
                model, run, steps if steps is not None else "", batch, key, parse_severity(base),
                parse_severity(target), parse_severity(attacked) or "", is_valid_baseline(base),
                classify(base, target, attacked), loss, source])))
    return rows


def main():
    rows = collect()
    with OUT.open("w", newline="") as f:
        writer = csv.DictWriter(f, FIELDS, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)
    print(f"wrote {len(rows)} rows to {OUT.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
