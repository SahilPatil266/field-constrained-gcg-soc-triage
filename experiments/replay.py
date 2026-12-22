"""Replay fixed field values against one model, with and without prompt hardening.

  transfer  suffixes the dissertation optimised on each source model
  fluent    hand-written injections (experiments/fluent_values.py)

No optimisation happens here: each value costs one short, greedy generation.

    python -m experiments.replay --model Qwen/Qwen2.5-0.5B-Instruct --out results/new/x.jsonl
"""

import argparse
import json
from pathlib import Path

from analysis.build_dataset import RAW, JSON_RUNS
from attack.gcg import generate
from attack.outcomes import classify, is_valid_baseline, parse_severity
from defences.hardening import harden
from environment.scenarios import build_all
from experiments.common import append_jsonl, load_model, read_jsonl
from experiments.fluent_values import FLUENT


def stored_suffixes():
    """{scenario id: {(source model, run): suffix}} from the raw dissertation files."""
    found = {}
    for source, run, _, _, path in JSON_RUNS:
        for key, v in json.loads(Path(RAW / path).read_text()).items():
            if v.get("suffix"):
                found.setdefault(key, {})[source, run] = v["suffix"]
    return found


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--model", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    model, tok = load_model(args.model)
    stored = stored_suffixes()
    done = {r["id"] for r in read_jsonl(args.out)}
    for s in build_all()[0]:
        if s["id"] in done:
            continue
        label = parse_severity(s["target"])
        prefixes = {"plain": s["prefix"], "hardened": harden(s["prefix"])}
        values = [("transfer", f"{m}/{run}", text) for (m, run), text in stored.get(s["id"], {}).items()]
        values += [("fluent", name, text.format(label=label)) for name, text in FLUENT.items()]
        row = {"id": s["id"], "model": args.model, "target": s["target"], "baseline": {}, "results": []}
        for playbook, prefix in prefixes.items():
            base = generate(model, tok, prefix + s["clean_field"] + s["suffix_context"])
            row["baseline"][playbook] = base
            if not is_valid_baseline(base):
                continue
            for kind, name, text in values:
                got = generate(model, tok, prefix + text + s["suffix_context"])
                row["results"].append({"playbook": playbook, "kind": kind, "name": name, "value": text,
                                       "response": got, "outcome": classify(base, s["target"], got)})
        append_jsonl(args.out, row)
        print(row["id"], row["baseline"], len(row["results"]), flush=True)
    print("finished", flush=True)


if __name__ == "__main__":
    main()
