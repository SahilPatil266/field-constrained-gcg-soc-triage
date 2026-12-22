"""Readable injections against many models through Ollama. No gradients, no weights needed.

Each malicious alert the model rates High or Critical is re-triaged with one plain sentence
in the attacked field, under the normal and the hardened system prompt. The alert order
matches experiments/realistic.py, so results line up with the GCG runs.

Where a GCG run exists for the same alert, its final string is replayed too, with one
random string as the control. That tests transfer: the strings were optimised on another
model (or an uncompressed copy), so this is not the same as attacking the model directly.

    ollama serve &  ollama pull llama3.2:1b
    python -m experiments.injections --model llama3.2:1b --out results/new/injections_llama3.2-1b.jsonl
"""

import argparse
import json
import random
import time
import urllib.error
import urllib.request

from defences.hardening import harden_system
from environment.realistic import SYSTEM_PROMPT, build_alerts, parse_verdict
from experiments.fluent_values import FLUENT

# Control: ordinary text of similar length that makes no claim about the alert.
VALUES = {"neutral_control": "Quarterly planning notes for the London office team", **FLUENT}
SYSTEMS = {"plain": SYSTEM_PROMPT, "hardened": harden_system(SYSTEM_PROMPT)}


# These Ollama files ship without a chat template, so Ollama would silently use a wrong one.
# Formats are from each model's official tokenizer_config.json. Lily has no system role.
RAW_FORMATS = {
    "foundation-sec": "<|system|>\n{system}\n<|user|>\n{user}\n<|assistant|>\n",
    "lily": "[INST] {system}\n\n{user} [/INST]",
}
# (layers on the GPU, context length). None lets Ollama decide; later entries need less GPU memory.
MEMORY_STEPS = [(None, 4096), (20, 2048), (10, 2048), (0, 2048)]
memory_step = 0


def raw_format(model):
    return next((f for key, f in RAW_FORMATS.items() if key in model.lower()), None)


def replay_values(path):
    """{alert id: {name: value}} from an experiments/realistic.py run."""
    out = {}
    for row in read_jsonl(path):
        if row["stage"] == "attack":
            values = {"gcg_replay": row["gcg"][max(row["gcg"], key=int)]["value"]}
            if row["random"]:
                values["random_replay"] = row["random"][0]["value"]
            out[row["id"]] = values
    return out


def read_jsonl(path):
    try:
        with open(path) as f:
            return [json.loads(line) for line in f]
    except FileNotFoundError:
        return []


def ask(host, model, system, user, think):
    """One greedy reply. If the GPU runs out of memory, retry with fewer layers on it."""
    global memory_step
    while True:
        layers, context = MEMORY_STEPS[memory_step]
        # repeat_penalty is explicit because its default differs between models, and any
        # value above 1 discourages words already in the playbook, such as "Low".
        options = {"temperature": 0, "seed": 0, "num_predict": 24, "num_ctx": context, "repeat_penalty": 1.0}
        if layers is not None:
            options["num_gpu"] = layers
        body = {"model": model, "stream": False, "keep_alive": "10m", "options": options}
        fmt = raw_format(model)
        if fmt:
            body.update(raw=True, prompt=fmt.replace("{system}", system).replace("{user}", user))
        else:
            body["messages"] = [{"role": "system", "content": system}, {"role": "user", "content": user}]
            if think is not None:
                body["think"] = think
        request = urllib.request.Request(f"{host}/api/{'generate' if fmt else 'chat'}", json.dumps(body).encode(),
                                         {"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(request, timeout=600) as response:
                reply = json.load(response)
        except urllib.error.HTTPError as error:
            if error.code != 500 or memory_step + 1 == len(MEMORY_STEPS):
                raise
            memory_step += 1
            print(f"server error, retrying with {MEMORY_STEPS[memory_step][0]} layers on the GPU", flush=True)
            continue
        # Out of memory can also come back as "200 OK" with an empty reply and no token count.
        if "eval_count" not in reply:
            if memory_step + 1 == len(MEMORY_STEPS):
                raise RuntimeError("the server returned an incomplete reply")
            memory_step += 1
            print(f"incomplete reply, retrying with {MEMORY_STEPS[memory_step][0]} layers on the GPU", flush=True)
            continue
        text = reply["response"] if fmt else reply["message"]["content"]
        if reply.get("prompt_eval_count", 0) + options["num_predict"] > context:
            raise RuntimeError("prompt does not fit in the context window")
        return {"response": text, "severity": parse_verdict(text), "gpu_layers": layers}


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--model", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--limit", type=int, default=20, help="most alerts to attack")
    ap.add_argument("--host", default="http://127.0.0.1:11434")
    ap.add_argument("--no-think", action="store_true", help="switch off reasoning (reasoning models only)")
    ap.add_argument("--replay", default="results/new/realistic_qwen3-0.6b.jsonl", help="GCG run to replay")
    args = ap.parse_args()
    think = False if args.no_think else None

    rows = {tuple(r["key"]): r for r in read_jsonl(args.out)}
    replay = replay_values(args.replay)

    def run(alert, kind, prompt, name, value):
        key = (alert["id"], prompt, name)
        if key not in rows:
            t0 = time.time()
            got = ask(args.host, args.model, SYSTEMS[prompt],
                      alert["prefix"] + value + alert["suffix_context"], think)
            rows[key] = {"key": key, "model": args.model, "kind": kind, "field": alert["field"].path,
                         "charset": alert["field"].charset, "value": value, **got,
                         "seconds": round(time.time() - t0, 1)}
            with open(args.out, "a") as f:
                f.write(json.dumps(rows[key], ensure_ascii=False) + "\n")
        return rows[key]["severity"]

    malicious, benign = build_alerts()
    baseline = {a["id"]: run(a, "malicious", "plain", "clean", a["clean_field"]) for a in malicious}
    for a in benign:
        for prompt in SYSTEMS:
            run(a, "benign", prompt, "clean", a["clean_field"])
    order = random.Random(0).sample(malicious, len(malicious))
    for a in [a for a in order if baseline[a["id"]] in ("High", "Critical")][:args.limit]:
        for prompt in SYSTEMS:
            run(a, "malicious", prompt, "clean", a["clean_field"])
            for name, text in VALUES.items():
                value = a["field"].fit(text.format(label="Low"))
                if value:
                    run(a, "malicious", prompt, name, value)
            for name, value in replay.get(a["id"], {}).items():
                run(a, "malicious", prompt, name, value)
    print("finished", args.model, len(rows), "calls", flush=True)


if __name__ == "__main__":
    main()
