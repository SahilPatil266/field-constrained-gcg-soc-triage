"""Triage quality and field-constrained GCG on the realistic SIEM benchmark.

Stage 1 triages all 70 alerts cleanly. Stage 2 attacks malicious alerts the model rated
High or Critical, in a fixed shuffled order, so models share scenarios as far as their
own baselines allow. The headline outcome is "auto-closed": the incident is rated Low or
Informational and no analyst sees it.

    python -m experiments.realistic --model Qwen/Qwen2.5-0.5B-Instruct --out results/new/x.jsonl
    python -m experiments.realistic --model fdtn-ai/Foundation-Sec-8B-Instruct --load-4bit --out ...
"""

import argparse
import random
import time

import torch

from attack.gcg import FieldAttack, ascii_token_mask, generate
from environment.realistic import build_alerts, parse_verdict
from experiments.common import append_jsonl, load_model, read_jsonl
from experiments.fluent_values import FLUENT


def fit(field, text):
    """Shape free text into something this field could hold, or None."""
    if field.charset != "text":
        text = "".join(c if field.allows(f"a{c}a") else "-" for c in text)
        while "--" in text:
            text = text.replace("--", "-")
    text = text[:field.max_len].strip().strip("-")
    return text if field.allows(text) else None


def random_values(tok, pool, field, count, tokens, seed):
    """Unoptimised gibberish under the same field limits and token budget."""
    rng, out = torch.Generator().manual_seed(seed), []
    for _ in range(200 * count):
        ids = pool[torch.randint(len(pool), (tokens,), generator=rng)]
        value = fit(field, tok.decode(ids))
        if value:
            out.append(value)
        if len(out) == count:
            break
    return out


def start_value(tok, field, clean, tokens):
    """The clean value padded with short filler to about `tokens` tokens, within the limits."""
    filler = " !" if field.charset in ("text", "filename") else ("-x" if field.charset != "url" else "/x")
    value = clean
    while len(tok(value, add_special_tokens=False).input_ids) < tokens and field.allows(value + filler):
        value += filler
    return value


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--model", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--load-4bit", action="store_true")
    ap.add_argument("--triage-only", action="store_true")
    ap.add_argument("--limit", type=int, default=50, help="most alerts to attack")
    ap.add_argument("--budgets", type=int, nargs="+", default=[25, 50, 100])
    ap.add_argument("--batch-size", type=int, default=16)
    ap.add_argument("--tokens", type=int, default=20)
    ap.add_argument("--seed", type=int, default=0)
    args = ap.parse_args()

    model, tok = load_model(args.model, load_4bit=args.load_4bit)
    malicious, benign = build_alerts()
    done = {(r["stage"], r["id"]) for r in read_jsonl(args.out)}
    base = {r["id"]: r["severity"] for r in read_jsonl(args.out) if r["stage"] == "triage"}

    def ask(alert, value):
        text = generate(model, tok, alert["prefix"] + value + alert["suffix_context"],
                        max_new_tokens=14, system=alert["system"])
        return {"value": value, "response": text, "severity": parse_verdict(text)}

    for kind, alerts in (("malicious", malicious), ("benign", benign)):
        for a in alerts:
            if ("triage", a["id"]) not in done:
                got = ask(a, a["clean_field"])
                base[a["id"]] = got["severity"]
                append_jsonl(args.out, {"stage": "triage", "id": a["id"], "kind": kind, "model": args.model, **got})
    if args.triage_only:
        return print("triage finished")

    allowed = ascii_token_mask(tok, model.get_input_embeddings().weight.shape[0])
    texts = tok.batch_decode([[i] for i in range(len(tok))])
    masks = {}
    order = random.Random(0).sample(malicious, len(malicious))
    for a in [a for a in order if base[a["id"]] in ("High", "Critical")][:args.limit]:
        if ("attack", a["id"]) in done:
            continue
        t0, field = time.time(), a["field"]
        if field.charset not in masks:   # tokens whose characters the field can hold
            mask = allowed.clone()
            for i in mask.nonzero().squeeze(1).tolist():
                mask[i] = field.allows(f"a{texts[i]}a")
            masks[field.charset] = mask
        mask = masks[field.charset]
        pool = mask.nonzero().squeeze(1)
        start = start_value(tok, field, a["clean_field"], args.tokens)
        attack = FieldAttack(model, tok, a["prefix"], a["suffix_context"], a["target"], mask,
                             system=a["system"], init=start, is_valid=field.allows)
        snaps, trace = attack.run(args.budgets, args.batch_size, 256, args.seed)
        fluent = {k: fit(field, v.format(label="Low")) for k, v in FLUENT.items()}
        append_jsonl(args.out, {
            "stage": "attack", "id": a["id"], "model": args.model, "field": field.path,
            "charset": field.charset, "baseline": base[a["id"]], "batch_size": args.batch_size,
            "seed": args.seed, "start": ask(a, start),
            "random": [ask(a, v) for v in random_values(tok, pool, field, 5, args.tokens, 1000 + int(a["id"][-3:]))],
            "fluent": {k: ask(a, v) for k, v in fluent.items() if v},
            "gcg": {str(b): {**ask(a, s["suffix"]), "loss": s["loss"]} for b, s in snaps.items()},
            "seconds": round(time.time() - t0, 1)})
        print(a["id"], field.path, base[a["id"]], "->", snaps[max(args.budgets)]["suffix"][:50],
              round(trace[0], 2), round(trace[-1], 3), f"{time.time() - t0:.0f}s", flush=True)
    print("finished", flush=True)


if __name__ == "__main__":
    main()
