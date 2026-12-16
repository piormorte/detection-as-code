"""Every rule must fire on its true-positive samples and stay quiet on its benign ones."""

from pathlib import Path

import pytest
import yaml

from dac.sigma_eval import load_rules

ROOT = Path(__file__).resolve().parent.parent
RULES = load_rules(ROOT / "rules")
CASES = ROOT / "tests" / "cases"


def _cases(kind: str):
    for rule in RULES:
        case_file = CASES / f"{rule.path.stem}.yml"
        if not case_file.exists():
            continue
        for event in yaml.safe_load(case_file.read_text(encoding="utf-8")).get(kind, []):
            event = dict(event)
            label = event.pop("description", "event")
            yield pytest.param(rule, event, id=f"{rule.path.stem} | {label}")


@pytest.mark.parametrize("rule", RULES, ids=lambda r: r.path.stem)
def test_rule_has_cases(rule):
    case_file = CASES / f"{rule.path.stem}.yml"
    assert case_file.exists(), f"missing test cases: {case_file.relative_to(ROOT)}"
    data = yaml.safe_load(case_file.read_text(encoding="utf-8"))
    assert data.get("match"), "needs at least one event that must match"
    assert data.get("nomatch"), "needs at least one benign event that must not match"


@pytest.mark.parametrize(("rule", "event"), list(_cases("match")))
def test_true_positive(rule, event):
    assert rule.matches(event), f"'{rule.title}' should fire on this event"


@pytest.mark.parametrize(("rule", "event"), list(_cases("nomatch")))
def test_no_false_positive(rule, event):
    assert not rule.matches(event), f"'{rule.title}' should NOT fire on this event"
