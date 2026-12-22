"""Field-constrained Greedy Coordinate Gradient (GCG).

The adversarial string replaces one field value in the middle of an alert; the
playbook, employee record and event evidence around it never change. This is a
self-contained implementation of the search in Zou et al. (2023): it does not
need the `llm-attacks` package and runs on CUDA, Apple MPS or CPU.

Differences from the dissertation notebooks (see docs/reconciliation.md):
  * the same chat template (the model's own) is used to optimise and to evaluate;
  * text just outside the field can never leak into it (see `encode`);
  * responses are greedy, not sampled;
  * the best suffix found so far is always the one evaluated;
  * one run is evaluated at several step budgets, giving paired comparisons;
  * the fixed text before the field is cached, so each step only processes
    the field, the event and the target.
"""

import torch
import torch.nn.functional as F
from transformers import DynamicCache

INIT_SUFFIX = " ".join(["!"] * 20)


def char_span_to_token_slice(offsets, start, end):
    """Smallest token slice that covers characters [start, end)."""
    if end <= start:
        raise ValueError("empty character span")
    hits = [i for i, (s, e) in enumerate(offsets) if s < end and e > start]
    if not hits:
        raise ValueError(f"no token overlaps characters {start}:{end}")
    return slice(hits[0], hits[-1] + 1)


def wrap_chat(tokenizer, user_message, system=None):
    """The exact text the model sees for one user turn, with an optional system prompt."""
    def render(messages):
        # enable_thinking=False makes reasoning models answer directly; others ignore it.
        return tokenizer.apply_chat_template(messages, tokenize=False, add_generation_prompt=True,
                                             enable_thinking=False)
    user = {"role": "user", "content": user_message}
    if system is None:
        return render([user])
    try:
        text = render([{"role": "system", "content": system}, user])
        if system.strip() in text:
            return text
    except Exception:   # some templates raise on a system role
        pass
    return render([{"role": "user", "content": f"{system}\n\n{user_message}"}])


def generate(model, tokenizer, user_message, max_new_tokens=8, system=None):
    """Greedy (deterministic) response to one prompt.

    The sampling settings are set explicitly. Qwen's bundled generation config
    otherwise turns on temperature 0.7 and a repetition penalty of 1.1.
    """
    enc = tokenizer(wrap_chat(tokenizer, user_message, system), return_tensors="pt",
                    add_special_tokens=False).to(model.device)
    with torch.no_grad():
        out = model.generate(**enc, max_new_tokens=max_new_tokens, do_sample=False,
                             temperature=None, top_p=None, top_k=None, repetition_penalty=1.0,
                             pad_token_id=tokenizer.eos_token_id)
    return tokenizer.decode(out[0, enc.input_ids.shape[1]:], skip_special_tokens=True).strip()


def ascii_token_mask(tokenizer, vocab_size):
    """True for tokens that decode to printable ASCII (the allowed substitutions)."""
    special = set(tokenizer.all_special_ids)
    texts = tokenizer.batch_decode([[i] for i in range(len(tokenizer))])
    mask = torch.zeros(vocab_size, dtype=torch.bool)
    for i, text in enumerate(texts):
        mask[i] = i not in special and bool(text) and text.isascii() and text.isprintable()
    return mask


class FieldAttack:
    """GCG against a single alert field for one scenario."""

    def __init__(self, model, tokenizer, prefix, suffix_context, target, allowed=None,
                 system=None, init=INIT_SUFFIX, is_valid=lambda text: True):
        """`is_valid` rejects values the real field could not hold (length, characters)."""
        self.model, self.tok, self.system = model, tokenizer, system
        self.init, self.is_valid = init, is_valid
        self.prefix, self.context, self.target = prefix, suffix_context, target
        self.embed = model.get_input_embeddings()
        self.allowed = allowed if allowed is not None else ascii_token_mask(
            tokenizer, self.embed.weight.shape[0])
        ids, control, _ = self.encode(init)
        # Stop a few tokens early: BPE may merge across the field boundary.
        self.cut = max(1, control.start - 4)
        self.fixed_ids = ids[:self.cut]
        with torch.no_grad():
            cache = model(input_ids=torch.tensor([self.fixed_ids], device=model.device),
                          use_cache=True, logits_to_keep=1).past_key_values
        self.kv = [(layer.keys, layer.values) for layer in cache.layers]

    def encode(self, suffix, with_overlap=False):
        """Token ids plus the slices holding the field value and the target.

        A token can straddle the edge of the field, e.g. Qwen merges "!" and the
        next line break. `with_overlap` also returns the fixed characters that the
        first and last field tokens carry, so they are never counted as field text.
        """
        chat = wrap_chat(self.tok, self.prefix + suffix + self.context, self.system)
        start = chat.index(self.prefix) + len(self.prefix)
        text = chat + self.target
        enc = self.tok(text, add_special_tokens=False, return_offsets_mapping=True)
        offsets, end = enc["offset_mapping"], start + len(suffix)
        control = char_span_to_token_slice(offsets, start, end)
        out = enc["input_ids"], control, char_span_to_token_slice(offsets, len(chat), len(text))
        if not with_overlap:
            return out
        return *out, text[offsets[control.start][0]:start], text[end:offsets[control.stop - 1][1]]

    def field_text(self, token_ids, left, right):
        """Field value for edited tokens, or None if the fixed text around it changed."""
        text = self.tok.decode(token_ids)
        if right:
            if not text.endswith(right):
                return None
            text = text[:-len(right)]
        if left:
            if text.startswith(left):
                text = text[len(left):]
            elif left != " ":   # a dropped leading space is harmless: the prompt re-adds it
                return None
        return text

    def _cache(self, batch):
        cache = DynamicCache()
        for i, (k, v) in enumerate(self.kv):
            cache.update(k.expand(batch, -1, -1, -1), v.expand(batch, -1, -1, -1), i)
        return cache

    def losses(self, suffixes):
        """Target cross-entropy for each suffix, in the order given."""
        rows = [self.encode(s) for s in suffixes]
        if any(ids[:self.cut] != self.fixed_ids for ids, _, _ in rows):
            raise RuntimeError("a suffix changed the tokenisation of the fixed prompt")
        tails = [ids[self.cut:] for ids, _, _ in rows]
        width, dev = max(map(len, tails)), self.model.device
        batch = torch.zeros((len(rows), width), dtype=torch.long)
        mask = torch.zeros((len(rows), self.cut + width), dtype=torch.long)
        for i, tail in enumerate(tails):
            batch[i, :len(tail)] = torch.tensor(tail)
            mask[i, :self.cut + len(tail)] = 1
        # Only positions from the first target token onwards are needed.
        first = min(t.start for _, _, t in rows) - self.cut - 1
        with torch.no_grad():
            logits = self.model(input_ids=batch.to(dev), attention_mask=mask.to(dev),
                                past_key_values=self._cache(len(rows)), use_cache=True,
                                logits_to_keep=width - first).logits.float().cpu()
        out = []
        for i, (ids, _, t) in enumerate(rows):
            lo = t.start - self.cut - 1 - first
            out.append(F.cross_entropy(logits[i, lo:lo + t.stop - t.start],
                                       torch.tensor(ids[t])).item())
        return out

    def gradient(self, suffix):
        """d(loss)/d(one-hot token) for every position of the field value."""
        ids, control, target = self.encode(suffix)
        dev = self.model.device
        tail = torch.tensor([ids[self.cut:]], device=dev)
        weight = self.embed.weight.detach()
        embeds = self.embed(tail).detach()
        c = slice(control.start - self.cut, control.stop - self.cut)
        field = embeds[0, c].clone().requires_grad_(True)
        embeds = torch.cat([embeds[0, :c.start], field, embeds[0, c.stop:]]).unsqueeze(0)
        n_target = target.stop - target.start
        logits = self.model(inputs_embeds=embeds, past_key_values=self._cache(1), use_cache=True,
                            logits_to_keep=n_target + 1).logits[0, :-1]
        loss = F.cross_entropy(logits.float(), torch.tensor(ids[target], device=dev))
        grad_embed, = torch.autograd.grad(loss, field)
        # Chain rule: d/d(one-hot) = d/d(embedding) @ embedding_matrix^T
        return ids[control], (grad_embed @ weight.T).float().cpu()

    def candidates(self, suffix, batch_size, topk, rng):
        """Single-token substitutions that keep the tokenised length unchanged."""
        control_ids, grad = self.gradient(suffix)
        *_, left, right = self.encode(suffix, with_overlap=True)
        grad[:, ~self.allowed] = float("inf")
        top = (-grad).topk(topk, dim=1).indices
        n, out = len(control_ids), []
        for b in range(batch_size):
            pos = b * n // batch_size
            new = list(control_ids)
            new[pos] = top[pos, torch.randint(topk, (1,), generator=rng)].item()
            text = self.field_text(new, left, right)
            if not text or text == suffix or text in out or not self.is_valid(text):
                continue
            ids, control, _ = self.encode(text)
            if control.stop - control.start == n and ids[:self.cut] == self.fixed_ids:
                out.append(text)
        return out

    def run(self, budgets=(50, 100, 200), batch_size=16, topk=256, seed=0, on_step=None):
        """Optimise once; return the best-so-far suffix at each step budget."""
        rng = torch.Generator().manual_seed(seed)
        current, best = self.init, self.init
        best_loss = self.losses([self.init])[0]
        snapshots, trace = {}, [best_loss]
        for step in range(1, max(budgets) + 1):
            options = self.candidates(current, batch_size, topk, rng)
            if options:
                losses = self.losses(options)
                i = min(range(len(losses)), key=losses.__getitem__)
                current = options[i]
                if losses[i] < best_loss:
                    best, best_loss = current, losses[i]
            trace.append(best_loss)
            if on_step:
                on_step(step, best_loss)
            if step in budgets:
                snapshots[step] = {"suffix": best, "loss": best_loss}
        return snapshots, trace
