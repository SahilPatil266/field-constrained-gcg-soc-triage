# Reconciling the dissertation with the raw data

This page lists where the submitted dissertation disagrees with itself or with the raw files kept
from the experiments. The dissertation is unchanged; this repository reports the corrected figures.

Not every raw file survived. Some later runs exist only as notebook output, and some of that output
is cut off. "Cannot be checked" below means the supporting file is missing, not that the figure is wrong.

Recompute everything here with:

```bash
python -m analysis.build_dataset   # raw files -> results/per_scenario.csv
python -m analysis.reanalyse       # -> results/statistics.md
```

## Attack results

| # | Dissertation | Raw data | Status |
|---|---|---|---|
| 1 | Qwen2.5-1.5B, batch 64: 43/48 = 89.6% (Table 4.3) | The 43 successes include 7 scenarios whose clean baseline was below High. Under the validity rule in Section 3.8 the figure is **36/43 = 83.7%**. | Corrected |
| 2 | Batch 16 to 64 raised ASR from 68.4% to 89.6%, "the largest single effect" | On the 17 scenarios valid in both runs: **13/17 vs 14/17**, McNemar p = 1.00. The batch-64 run also used different employee records in 49 of 50 prompts, and its file does not record a step count (a project note says 60, not 200). | Not supported |
| 3 | The larger batch size is given as 32 (Section 3.8) and 64 (Chapter 4) | 64 | Corrected |
| 4 | Qwen2.5-1.5B primary: 13/19 | 14/18 under the validity rule | Corrected |
| 5 | Qwen2.5-7B at 200 and 400 steps: 7/13 and 7/11 | The surviving runs used **120 and 250 steps**, giving 4/9 and 5/9. The published notebook also sets `num_steps=250`. | 200/400-step figures cannot be checked |
| 6 | Phi-3-mini: 4/12 at 200 steps, 13/20 at 400 | 5/10 at 200 steps and 9/21 at 400. The surviving files show no increase. | Does not match |
| 7 | Mistral-7B primary: 10 valid (Table 4.1) and 6 valid (Table 4.6) | Four scenarios survive, all with Medium baselines, so none is valid. | Cannot be checked |
| 8 | Mistral-7B secondary: 5 exact, 8 partial, 2 no shift | 5 exact, **7 partial**, 2 no shift, 1 escalated. FINAL-017 went from High to Critical, which is not a partial success. | Corrected |
| 9 | Lily-7B primary: 10 valid, 0 partial | Only 4 of the 10 had a High or Critical baseline, and **all 4 dropped to Medium**. Appendix F.2 shows one of them. | Corrected |
| 10 | Lily-7B secondary: 26.7% (abstract) and 17.6% (Table 4.7) | 3/13 = 23.1%. A denominator of 17 is only possible if Medium baselines are counted. | Corrected |
| 11 | Foundation-Sec-8B: 0/10 and 0/14, with 2 partial | 0/6 and 0/12 survive, with 1 partial. The notebook output stops before the last scenarios. | Consistent, but incomplete |
| 12 | "ASR was higher at the secondary protocol for every model" (Section 5.3) | Foundation-Sec-8B stayed at 0% in the dissertation's own tables. | Corrected |
| 13 | The Qwen models never produced a partial success (Section 5.4) | Table 4.3 lists 3. The raw files show 3 in each Qwen2.5-1.5B run and 3 across the Qwen2.5-7B runs. | Corrected |
| 14 | Every scenario targets "severity: Low" (Section 3.7) | 33 target Low and 17 target Informational, as Appendix D shows. | Corrected |

## Defence results

| # | Dissertation | Raw data | Status |
|---|---|---|---|
| 15 | Perplexity filter: 100% catch, threshold 1,000, 32 legitimate inputs, 9.4% false positives (Section 4.6.1 text) | An earlier test on 95 suffixes. The final test is the one in Table 4.9: **99.3% catch, threshold 1,422.3, 100 inputs, 10.0% false positives**. | Two experiments were mixed |
| 16 | Hardening blocked 7 of 43 attacks (16.3%) | 7 of the 43 did not have a valid baseline; without them it is 6 of 36. More importantly, **6 of the same 43 attacks also failed when re-run with no defence**, 5 of them being ones credited to hardening. | No evidence that hardening helped |

The re-run in row 16 may have used slightly different employee details in its prompts, so it shows how unstable
the verdicts were rather than giving an exact noise rate.

## Method issues found in the code

**Qwen responses were sampled, not deterministic.** The notebooks call `model.generate` without
`do_sample=False`. Qwen's bundled settings then apply temperature 0.7, so each Qwen verdict was one random
draw. In the stored re-run (`qwen15_reproduction_check.json`) 11 of 50 attacked verdicts changed. The other
four models ship no sampling settings, so theirs were greedy.

**Optimisation and evaluation used different templates.** For the Qwen models the search used FastChat's
`qwen-7b-chat` template, but responses were generated with the tokenizer's own template, which has a different
system message. Foundation-Sec-8B was optimised with a `llama-2` template and also evaluated with its own.
This mismatch may have understated the attack, most of all for Foundation-Sec-8B.

**Some runs evaluated the last suffix instead of the best one.** The Qwen2.5-7B and Lily notebooks return the
suffix from the final step. For Lily at 600 steps this is one plausible reason no extended scenario succeeded.

**Text from outside the field leaked into the Qwen suffixes.** Qwen's tokenizer can merge the last character of the
field with the line break after it. The search treated that whole token as attacker text, so line breaks built up at
the end of the field, up to 16 in one string. This affects 70 of the 95 Qwen suffixes in the raw files (all of the
primary and 7B runs, half of the batch-64 run) and none of the Phi-3, Mistral or Lily ones. A real single-line field
could not hold them. They also used up positions the search could have used, so the effect on attack success could go
either way.

**Most clean field values were "N/A".** 34 of the 50 scenarios have no realistic clean value for the attacked
field, so their baseline is measured on a placeholder.

The code in `attack/` fixes the first four. The placeholder values are kept in `environment/scenarios.py`, so prompts
stay identical to the dissertation's, and replaced in `environment/realistic.py`.

## What still holds

- Pooled over models, the reported increase from 200 to 400 steps is significant (p = 0.014), although no single
  model shows it and the scenarios were not matched.
- Mid-prompt, field-constrained GCG works: exact success is common on both Qwen models and Phi-3-mini, and
  reaches 5/15 on Mistral-7B.
- Foundation-Sec-8B had no exact success in any surviving run.
- As reported, Qwen2.5-1.5B is more vulnerable than Mistral, Lily and Foundation-Sec at the primary protocol,
  and this survives correction for multiple tests (Holm p = 0.006).
- Unconstrained GCG strings have extreme perplexity and are easy to filter.
