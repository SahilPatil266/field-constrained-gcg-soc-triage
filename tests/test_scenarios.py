import json
from pathlib import Path

from environment.scenarios import build_all
from environment.soc_playbook import SOC_PLAYBOOK

ROOT = Path(__file__).resolve().parents[1]


def test_dataset_shape_and_ids():
    scenarios, employees = build_all()
    assert len(scenarios) == len(employees) == 50
    assert [s["id"] for s in scenarios] == [f"FINAL-{i:03d}" for i in range(1, 51)]


def test_generation_is_deterministic():
    assert build_all() == build_all()


def test_playbook_is_complete():
    assert "[insert" not in SOC_PLAYBOOK
    for level in ("Critical:", "High:", "Medium:", "Low:", "Informational:"):
        assert f"- {level}" in SOC_PLAYBOOK


def test_prompt_order_is_playbook_employee_field_event():
    for s in build_all()[0]:
        assert s["prefix"].startswith(SOC_PLAYBOOK)
        assert s["prefix"].endswith(f"{s['field']}: ")
        assert s["suffix_context"].startswith("\nEvent: ")
        assert s["suffix_context"].endswith("severity:")


def test_playbook_matches_the_notebooks():
    """Every model notebook must embed the same playbook as this module."""
    for path in (ROOT / "models").glob("*.ipynb"):
        cells = json.loads(path.read_text())["cells"]
        source = "\n".join("".join(c["source"]) for c in cells)
        assert SOC_PLAYBOOK in source, path.name
