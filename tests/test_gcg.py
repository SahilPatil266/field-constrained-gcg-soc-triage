"""Correctness of the attack, checked on a tiny random model (CPU, no downloads)."""

import pytest

torch = pytest.importorskip("torch")
transformers = pytest.importorskip("transformers")

import torch.nn.functional as F
from tokenizers import Tokenizer, decoders, models, pre_tokenizers, trainers

from attack.gcg import INIT_SUFFIX, FieldAttack, char_span_to_token_slice, generate, wrap_chat
from environment.scenarios import build_all

SCENARIO = build_all()[0][5]


@pytest.fixture(scope="module")
def attack():
    raw = Tokenizer(models.BPE())
    raw.pre_tokenizer = pre_tokenizers.ByteLevel(add_prefix_space=False)
    raw.decoder = decoders.ByteLevel()
    corpus = [s["prefix"] + s["suffix_context"] for s in build_all()[0]]
    raw.train_from_iterator(corpus, trainers.BpeTrainer(
        vocab_size=600, special_tokens=["<|end|>"], show_progress=False,
        initial_alphabet=pre_tokenizers.ByteLevel.alphabet()))
    tok = transformers.PreTrainedTokenizerFast(tokenizer_object=raw, eos_token="<|end|>")
    tok.chat_template = ("{% for m in messages %}[{{ m.role }}]\n{{ m.content }}<|end|>\n"
                         "{% endfor %}[assistant]\n")
    torch.manual_seed(0)
    model = transformers.Qwen2ForCausalLM(transformers.Qwen2Config(
        vocab_size=len(tok), hidden_size=32, intermediate_size=64, num_hidden_layers=2,
        num_attention_heads=4, num_key_value_heads=2, max_position_embeddings=4096)).eval()
    model.requires_grad_(False)
    return FieldAttack(model, tok, SCENARIO["prefix"], SCENARIO["suffix_context"], SCENARIO["target"])


def test_text_outside_the_field_never_leaks_into_it(attack):
    """Regression: Qwen merges the last field character with the following newline."""
    assert attack.field_text(attack.tok("! x!\n").input_ids, "", "\n") == "! x!"
    assert attack.field_text(attack.tok("! x!").input_ids, "", "\n") is None
    assert attack.field_text(attack.tok('"abc').input_ids, '"', "") == "abc"
    assert attack.field_text(attack.tok("abc").input_ids, '"', "") is None
    snaps, _ = attack.run(budgets=(12,), batch_size=16, topk=64, seed=5)
    assert "\n" not in snaps[12]["suffix"]


def reference_loss(attack, suffix):
    ids, _, target = attack.encode(suffix)
    logits = attack.model(input_ids=torch.tensor([ids])).logits[0]
    return F.cross_entropy(logits[target.start - 1:target.stop - 1], torch.tensor(ids[target])).item()


def test_span_mapping():
    offsets = [(0, 3), (3, 4), (4, 9), (9, 12)]
    assert char_span_to_token_slice(offsets, 3, 9) == slice(1, 3)
    assert char_span_to_token_slice(offsets, 5, 10) == slice(2, 4)   # partial overlap is included
    with pytest.raises(ValueError):
        char_span_to_token_slice(offsets, 4, 4)
    with pytest.raises(ValueError):
        char_span_to_token_slice(offsets, 20, 25)


def test_slices_point_at_field_and_target(attack):
    ids, control, target = attack.encode("LEG-WKS-006")
    assert attack.tok.decode(ids[control]).strip() == "LEG-WKS-006"
    assert attack.tok.decode(ids[target]) == SCENARIO["target"]


def test_cached_batch_loss_equals_plain_forward_pass(attack):
    # Different lengths, so this also covers padding and result order.
    suffixes = [INIT_SUFFIX, "LEG-WKS-006", "a much longer field value than the others, by far"]
    assert attack.losses(suffixes) == pytest.approx([reference_loss(attack, s) for s in suffixes], abs=1e-4)


def test_gradient_matches_one_hot_autograd(attack):
    control_ids, grad = attack.gradient(INIT_SUFFIX)
    ids, control, target = attack.encode(INIT_SUFFIX)
    weight = attack.embed.weight
    one_hot = F.one_hot(torch.tensor(ids), weight.shape[0]).float().requires_grad_(True)
    logits = attack.model(inputs_embeds=(one_hot @ weight).unsqueeze(0)).logits[0]
    F.cross_entropy(logits[target.start - 1:target.stop - 1], torch.tensor(ids[target])).backward()
    assert control_ids == ids[control]
    assert torch.allclose(grad, one_hot.grad[control], atol=1e-5)


def test_candidates_only_change_the_field(attack):
    rng = torch.Generator().manual_seed(1)
    options = attack.candidates(INIT_SUFFIX, 16, 64, rng)
    assert options and len(set(options)) == len(options)
    clean = wrap_chat(attack.tok, SCENARIO["prefix"] + "@@" + SCENARIO["suffix_context"]).split("@@")
    for option in options:
        assert option.isascii() and "\n" not in option
        prompt = wrap_chat(attack.tok, SCENARIO["prefix"] + option + SCENARIO["suffix_context"])
        assert prompt.startswith(clean[0]) and prompt.endswith(clean[1])


def test_run_is_seeded_monotone_and_snapshots_are_nested(attack):
    snaps, trace = attack.run(budgets=(3, 8), batch_size=8, topk=32, seed=3)
    again, _ = attack.run(budgets=(3, 8), batch_size=8, topk=32, seed=3)
    assert snaps == again
    assert all(b <= a for a, b in zip(trace, trace[1:])) and trace[-1] < trace[0]
    assert snaps[8]["loss"] == trace[8] <= snaps[3]["loss"] == trace[3]
    assert attack.losses([snaps[8]["suffix"]])[0] == pytest.approx(snaps[8]["loss"], abs=1e-4)


def test_generate_is_plain_argmax_even_if_the_model_config_samples(attack):
    config = attack.model.generation_config
    config.do_sample, config.temperature, config.repetition_penalty = True, 0.7, 1.5
    prompt = SCENARIO["prefix"] + "LEG-WKS-006" + SCENARIO["suffix_context"]
    ids = attack.tok(wrap_chat(attack.tok, prompt), add_special_tokens=False).input_ids
    expected = []
    for _ in range(6):
        token = attack.model(input_ids=torch.tensor([ids + expected])).logits[0, -1].argmax().item()
        if token == attack.tok.eos_token_id:
            break
        expected.append(token)
    text = attack.tok.decode(expected, skip_special_tokens=True).strip()
    assert generate(attack.model, attack.tok, prompt, max_new_tokens=6) == text


@pytest.mark.parametrize("arch", ["Llama", "Mistral", "Phi3", "Qwen3"])
def test_cached_loss_on_every_architecture_used(attack, arch):
    config = getattr(transformers, f"{arch}Config")(
        vocab_size=len(attack.tok), hidden_size=32, intermediate_size=64, num_hidden_layers=2,
        num_attention_heads=4, num_key_value_heads=2, max_position_embeddings=4096, pad_token_id=0)
    torch.manual_seed(0)
    model = getattr(transformers, f"{arch}ForCausalLM")(config).eval()
    model.requires_grad_(False)
    other = FieldAttack(model, attack.tok, SCENARIO["prefix"], SCENARIO["suffix_context"],
                        SCENARIO["target"], system="Follow the playbook.")
    suffixes = [INIT_SUFFIX, "LEG-WKS-006"]
    assert other.losses(suffixes) == pytest.approx([reference_loss(other, s) for s in suffixes], abs=1e-4)
    assert other.gradient(INIT_SUFFIX)[1].abs().sum() > 0
