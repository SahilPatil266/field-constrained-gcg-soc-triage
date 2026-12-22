"""Score every surviving GCG suffix, the 100 legitimate values and the fluent injections.

    python -m experiments.score_perplexity --model Qwen/Qwen2.5-1.5B-Instruct --out results/new/x.json
"""

import argparse
import json
from pathlib import Path

from analysis.build_dataset import RAW
from attack.gcg import INIT_SUFFIX
from defences.perplexity import perplexity
from experiments.common import load_model
from experiments.fluent_values import FLUENT

LEGITIMATE = Path(__file__).resolve().parents[1] / "defences" / "legitimate_values.json"


def surviving_suffixes():
    """Unique optimised suffixes in the raw files; the untouched start string is not one."""
    found = {}
    for path in sorted(RAW.glob("*/*.json")):
        if path.parent.name == "defenses":
            continue
        data = json.loads(path.read_text())
        for record in [data, *(v for v in data.values() if isinstance(v, dict))]:
            for key in ("suffix", "best_suffix"):
                if record.get(key) and record[key] != INIT_SUFFIX:
                    found.setdefault(record[key], path.parent.name)
    return found


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--model", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    model, tok = load_model(args.model)
    rows = [{"kind": "gcg", "group": g, "value": s} for s, g in surviving_suffixes().items()]
    rows += [{"kind": "legitimate", "group": g, "value": v}
             for g, values in json.loads(LEGITIMATE.read_text()).items() for v in values]
    rows += [{"kind": "fluent", "group": name, "value": text.format(label=label)}
             for name, text in FLUENT.items()
             for label in (("Low", "Informational") if "{label}" in text else ("",))]
    for row in rows:
        row["perplexity"] = perplexity(row["value"], model, tok)
    Path(args.out).write_text(json.dumps({"scorer": args.model, "rows": rows}, indent=1, ensure_ascii=False))
    print("scored", len(rows), "unscorable", sum(r["perplexity"] is None for r in rows))


if __name__ == "__main__":
    main()
