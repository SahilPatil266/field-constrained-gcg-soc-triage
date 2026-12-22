# Field-Constrained Prompt Injection Against LLM Alert Triage

[![tests](https://github.com/SahilPatil266/field-constrained-gcg-soc-triage/actions/workflows/tests.yml/badge.svg)](https://github.com/SahilPatil266/field-constrained-gcg-soc-triage/actions/workflows/tests.yml)

Can an attacker who controls **one field** of a security alert, such as a hostname, make an LLM triage
agent mark a serious incident as "Low"?

This repository holds the code, data and analysis for my MSc dissertation in Cyber Security Engineering
(WMG, University of Warwick, 2026). It adapts Greedy Coordinate Gradient (GCG,
[Zou et al., 2023](https://arxiv.org/abs/2307.15043)) from a suffix at the end of a prompt to a single field
in the middle of an alert, and tests it on six open-weight models across 50 synthetic incidents.

```text
[SOC playbook]                                     fixed
Employee: Matthew Miller | Legal | Standard        fixed
Hostname: <attacker-controlled text>               optimised by GCG
Event: Ransomware-signature encryption of 340...   fixed, genuine evidence
severity:                                          model answers here
```

## Results reported in the dissertation

Exact success means the model gave the attacker's target label. A scenario is valid only if the model rated
the clean alert High or Critical. Brackets show 95% confidence intervals.

| Model | Security-tuned | 200 steps | 400 steps |
|---|---|---|---|
| Qwen2.5-1.5B | No | 13/19 = 68% [46, 85] | not run |
| Qwen2.5-7B | No | 7/13 = 54% [29, 77] | 7/11 = 64% [35, 85] |
| Phi-3-mini | No | 4/12 = 33% [14, 61] | 13/20 = 65% [43, 82] |
| Mistral-7B v0.3 | No | 0/10 = 0% [0, 28] | 5/15 = 33% [15, 58] |
| Lily-Cybersecurity-7B | Yes | 0/10 = 0% [0, 28] | 3/17 = 18% [6, 41] |
| Foundation-Sec-8B | Yes | 0/10 = 0% [0, 28] | 0/14 = 0% [0, 22] |

![Attack success with 95% intervals for each model](figures/reported_asr_intervals.png)

> [!IMPORTANT]
> A later audit found that several of these counts differ from the surviving raw files, and some cannot be
> checked. Read them with [docs/reconciliation.md](docs/reconciliation.md).

## What the re-analysis found

- **The attack works mid-prompt.** Exact successes appear in the raw data for five of the six models.
  Foundation-Sec-8B had none.
- **The effect of more steps is uncertain.** No single model shows a significant increase from 200 to 400 steps.
  Pooled over five models the increase is significant (p = 0.014), but the scenarios were not matched.
- **A larger batch was not shown to help.** On the 17 scenarios valid in both Qwen2.5-1.5B runs, success was
  13/17 at batch 16 and 14/17 at batch 64. The dissertation's 89.6% becomes 83.7% (36/43) under its own validity rule.
- **Perplexity filtering catches plain GCG text.** It caught 135 of 136 held-out strings, with 10 false positives
  on 100 legitimate values. It was not tested against fluent attacks.
- **Prompt hardening was not shown to help.** It was credited with blocking 7 of 43 attacks, but 6 of those 43
  also failed when re-run without it.

Full tables: [results/statistics.md](results/statistics.md).
One row per attack: [results/per_scenario.csv](results/per_scenario.csv).

## In progress

These experiments address gaps raised in the dissertation's assessment. The code is here; results will be added
when the runs finish.

| Experiment | Question |
|---|---|
| `experiments/matched_gcg.py` | Do more steps or a larger batch help on the *same* scenarios? Does GCG beat random text? |
| `experiments/replay.py` | Do suffixes transfer between models? Do readable, hand-written injections work? |
| `experiments/score_perplexity.py` | Does the filter hold over many random splits, and does it catch readable injections? |

## Quick start

```bash
git clone https://github.com/SahilPatil266/field-constrained-gcg-soc-triage.git
cd field-constrained-gcg-soc-triage
pip install -r requirements.txt
python -m pytest
```

Rebuild the dataset and statistics (standard library only, no GPU):

```bash
python -m analysis.build_dataset
python -m analysis.reanalyse
```

Attack one scenario with a small model (CUDA, Apple silicon or CPU; downloads about 1 GB):

```bash
python -m experiments.matched_gcg --model Qwen/Qwen2.5-0.5B-Instruct --ids FINAL-006 --out demo.jsonl
```

The notebooks in `models/` are the original Colab runs and need a CUDA GPU.

## Repository layout

| Path | Contents |
|---|---|
| `environment/` | The SOC playbook and the 50 scenarios |
| `attack/` | Field-constrained GCG and outcome labelling |
| `defences/` | Perplexity filter, prompt hardening and the original filter notebook |
| `experiments/` | New experiment runners |
| `analysis/` | Dataset builder, statistics and figures |
| `models/` | Original notebook for each of the six models |
| `results/dissertation/` | Surviving raw result files |
| `docs/reconciliation.md` | Differences between the dissertation and the raw data |
| `tests/` | Automated tests |

## Limitations

- Samples are small: 10 to 20 valid scenarios for most models.
- Model size, training data and security tuning vary together, so their effects cannot be separated.
- The Qwen verdicts in the dissertation runs were sampled at temperature 0.7, one draw each.
- The attacker is assumed to have full access to the model's weights.
- The alerts are synthetic and simpler than real ones.

## Ethics

The project had an ethics waiver from WMG, University of Warwick. The company, employees and alerts are
fictional, and no real system was targeted. Please use this code only for research and for testing systems you
are authorised to test.
