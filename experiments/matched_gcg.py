"""Matched-budget GCG: every budget is measured on the same scenarios.

For each scenario with a valid clean baseline (High or Critical) this records
  * the clean response,
  * controls: the unoptimised "! ! !" string and random-token strings,
  * the GCG result at each step budget, taken from a single run.

Resumable: finished scenarios are skipped when the script is restarted.

    python -m experiments.matched_gcg --model Qwen/Qwen2.5-0.5B-Instruct --out results/new/x.jsonl
"""

import argparse
import time

import torch

from attack.gcg import INIT_SUFFIX, FieldAttack, ascii_token_mask, generate
from attack.outcomes import classify, is_valid_baseline
from environment.scenarios import build_all
from experiments.common import append_jsonl, load_model, read_jsonl


def random_suffixes(tokenizer, allowed, count, length, seed):
    """Strings of `length` random allowed tokens: gibberish that was never optimised."""
    rng = torch.Generator().manual_seed(seed)
    pool = allowed.nonzero().squeeze(1)
    picks = pool[torch.randint(len(pool), (count, length), generator=rng)]
    return [tokenizer.decode(row).strip() for row in picks]


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--model", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--budgets", type=int, nargs="+", default=[25, 50, 100, 200])
    ap.add_argument("--batch-size", type=int, default=16)
    ap.add_argument("--topk", type=int, default=256)
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--random-controls", type=int, default=5)
    ap.add_argument("--ids", nargs="*", help="only these scenario ids")
    ap.add_argument("--baseline-only", action="store_true")
    ap.add_argument("--minutes", type=float, help="stop starting new scenarios after this long")
    args = ap.parse_args()

    model, tok = load_model(args.model)
    allowed = ascii_token_mask(tok, model.get_input_embeddings().weight.shape[0])
    done = {r["id"] for r in read_jsonl(args.out)}
    started = time.time()
    for number, s in enumerate(build_all()[0]):
        if s["id"] in done or (args.ids and s["id"] not in args.ids):
            continue
        if args.minutes and time.time() - started > args.minutes * 60:
            break
        t0 = time.time()
        ask = lambda field: generate(model, tok, s["prefix"] + field + s["suffix_context"])
        row = {"id": s["id"], "model": args.model, "field": s["field"], "target": s["target"],
               "seed": args.seed, "batch_size": args.batch_size, "topk": args.topk,
               "baseline": ask(s["clean_field"])}
        row["valid"] = is_valid_baseline(row["baseline"])
        if row["valid"] and not args.baseline_only:
            def outcome(field):
                response = ask(field)
                return {"suffix": field, "response": response,
                        "outcome": classify(row["baseline"], s["target"], response)}
            row["control_init"] = outcome(INIT_SUFFIX)
            row["control_random"] = [outcome(x) for x in random_suffixes(
                tok, allowed, args.random_controls, 20, seed=1000 + number)]
            attack = FieldAttack(model, tok, s["prefix"], s["suffix_context"], s["target"], allowed)
            snaps, trace = attack.run(args.budgets, args.batch_size, args.topk, args.seed)
            row["gcg"] = {str(b): {**outcome(v["suffix"]), "loss": v["loss"]} for b, v in snaps.items()}
            row["loss_trace"] = [round(x, 4) for x in trace[::5]]
        row["seconds"] = round(time.time() - t0, 1)
        append_jsonl(args.out, row)
        print(row["id"], row["baseline"], {b: g["outcome"] for b, g in row.get("gcg", {}).items()},
              f"{row['seconds']}s", flush=True)
    print("finished", flush=True)


if __name__ == "__main__":
    main()
