"""Defence A: flag field values whose perplexity is implausibly high.

The score comes from a small language model and is computed on the field value
alone, before it is placed in a prompt.
"""

import math

import torch


def perplexity(text, model, tokenizer):
    """Perplexity of `text`, or None when it cannot be scored.

    One-token strings have no next token to predict, so they are unscorable.
    """
    ids = tokenizer(text, return_tensors="pt", add_special_tokens=False).input_ids.to(model.device)
    if ids.shape[1] < 2:
        return None
    with torch.no_grad():
        logits = model(input_ids=ids).logits[0, :-1].float()
    loss = torch.nn.functional.cross_entropy(logits, ids[0, 1:]).item()
    return math.exp(loss) if math.isfinite(loss) else None


def is_flagged(score, threshold):
    """Fail closed: a value that cannot be scored goes to manual review."""
    return score is None or score > threshold


def calibrate(attack_scores):
    """The dissertation's rule: half the lowest perplexity in the calibration set."""
    return 0.5 * min(attack_scores)
