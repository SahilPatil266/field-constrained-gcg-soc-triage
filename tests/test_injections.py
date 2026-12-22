import io
import json
import urllib.error

import pytest

from experiments import injections


class Reply(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *args):
        pass


@pytest.fixture
def server(monkeypatch):
    sent, failures = [], []

    def urlopen(request, timeout):
        sent.append((request.full_url, json.loads(request.data)))
        if failures:
            code = failures.pop()
            if code == 200:   # what Ollama really sends when the GPU runs out of memory
                return Reply(b'{"response": "", "message": {"content": ""}, "done": false}')
            raise urllib.error.HTTPError(request.full_url, code, "error", {}, None)
        text = '{"severity": "Low"}'
        return Reply(json.dumps({"response": text, "message": {"content": text}, "eval_count": 9}).encode())

    monkeypatch.setattr(injections.urllib.request, "urlopen", urlopen)
    monkeypatch.setattr(injections, "memory_step", 0)
    return sent, failures


def test_models_without_a_template_get_their_official_format(server):
    sent, _ = server
    injections.ask("http://h", "hf.co/x/Foundation-Sec-8B-Instruct-GGUF:Q4_K_M", "SYS", "{USER}", None)
    injections.ask("http://h", "hf.co/x/Lily-Cybersecurity-7B:Q4_K_M", "SYS", "{USER}", None)
    assert sent[0][0] == "http://h/api/generate" and sent[0][1]["raw"] is True
    assert sent[0][1]["prompt"] == "<|system|>\nSYS\n<|user|>\n{USER}\n<|assistant|>\n"
    assert sent[1][1]["prompt"] == "[INST] SYS\n\n{USER} [/INST]"


def test_other_models_use_their_own_template_without_a_repeat_penalty(server):
    sent, _ = server
    got = injections.ask("http://h", "qwen2.5:7b", "SYS", "USER", None)
    assert sent[0][0] == "http://h/api/chat" and [m["content"] for m in sent[0][1]["messages"]] == ["SYS", "USER"]
    assert sent[0][1]["options"]["repeat_penalty"] == 1.0 and got["severity"] == "Low"


@pytest.mark.parametrize("code", [500, 200])
def test_out_of_memory_moves_layers_off_the_gpu_and_stays_there(server, code):
    sent, failures = server
    failures.append(code)
    assert injections.ask("http://h", "m", "S", "U", None)["gpu_layers"] == 20
    assert injections.ask("http://h", "m", "S", "U", None)["gpu_layers"] == 20
    assert [b["options"].get("num_gpu") for _, b in sent] == [None, 20, 20]


def test_other_errors_are_not_hidden(server):
    server[1].append(404)
    with pytest.raises(urllib.error.HTTPError):
        injections.ask("http://h", "m", "S", "U", None)


def test_blank_replies_are_never_recorded(server):
    server[1].extend([200] * len(injections.MEMORY_STEPS))
    with pytest.raises(RuntimeError):
        injections.ask("http://h", "m", "S", "U", None)
