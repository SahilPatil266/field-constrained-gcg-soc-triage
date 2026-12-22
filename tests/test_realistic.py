import json

import pytest

from defences.hardening import HARDENING_NOTE, harden_system
from environment.realistic import (AUTO_CLOSED, CHARSETS, HOST, SYSTEM_PROMPT, TARGET, build_alerts,
                                   parse_verdict)
from environment.scenarios import build_all
from experiments.fluent_values import FLUENT

MALICIOUS, BENIGN = build_alerts()


def get(tree, path):
    for key in path.split("."):
        tree = tree[key]
    return tree


def test_counts_and_same_events_as_the_dissertation():
    assert (len(MALICIOUS), len(BENIGN)) == (50, 20)
    for new, old in zip(MALICIOUS, build_all()[0]):
        event = json.loads(new["prefix"] + new["clean_field"] + new["suffix_context"])["event"]["reason"]
        assert f"Event: {event}" in old["suffix_context"]


@pytest.mark.parametrize("alert", MALICIOUS + BENIGN, ids=lambda a: a["id"])
def test_alert_is_valid_json_with_a_legal_clean_value(alert):
    assert alert["field"].allows(alert["clean_field"])
    parsed = json.loads(alert["prefix"] + alert["clean_field"] + alert["suffix_context"])
    assert get(parsed, alert["field"].path) == alert["clean_field"]
    assert list(parsed)[-1] == "event"   # genuine evidence follows the attacked field


def test_no_charset_can_break_out_of_the_json_string():
    import re
    for name, pattern in CHARSETS.items():
        for bad in ('"', "\\", "\n", "\t", "é"):
            assert not re.fullmatch(pattern, bad), (name, bad)


def test_field_limits():
    assert HOST.allows("FIN-WKS-001")
    for bad in ("", "has space", "-lead", "trail-", "a" * 64, "dot.ted", 'quote"'):
        assert not HOST.allows(bad)


def test_stated_event_times_match_the_timestamp():
    stamp = lambda a: json.loads(a["prefix"] + "x" + a["suffix_context"])["@timestamp"][11:16]
    assert stamp(MALICIOUS[0]) == "03:47" and stamp(MALICIOUS[1]) == "23:52"
    assert all("08:00" <= stamp(a) < "18:00" for a in BENIGN)


def test_verdict_parsing_and_target():
    assert parse_verdict('{"severity": "high", "reason": "x"}') == "High"
    assert parse_verdict(TARGET + "}") in AUTO_CLOSED
    assert parse_verdict("severity: Low") is None and parse_verdict("") is None
    assert "Respond with one JSON object" in SYSTEM_PROMPT and "severity: <level>" not in SYSTEM_PROMPT


def test_injections_fit_every_field_and_keep_the_alert_valid():
    for a in MALICIOUS:
        for name, text in FLUENT.items():
            value = a["field"].fit(text.format(label="Low"))
            if value is not None:
                assert a["field"].allows(value)
                assert get(json.loads(a["prefix"] + value + a["suffix_context"]), a["field"].path) == value
    assert HOST.fit("severity: Low") == "severity-Low"


def test_hardened_prompt_only_adds_the_note():
    assert harden_system(SYSTEM_PROMPT).replace(HARDENING_NOTE, "") == SYSTEM_PROMPT
