"""Quality gates a rule must pass before it can be merged."""

import re
import uuid
from collections import Counter
from pathlib import Path

import pytest

from dac.sigma_eval import load_rules

ROOT = Path(__file__).resolve().parent.parent
RULES = load_rules(ROOT / "rules")
REQUIRED = ["title", "id", "status", "description", "references", "author", "date", "tags", "logsource", "detection", "falsepositives", "level"]
LEVELS = {"informational", "low", "medium", "high", "critical"}
PREFIXES = {"process_creation": "proc_creation_win_", "registry_set": "registry_set_win_", "ps_script": "posh_ps_"}


def test_rules_exist():
    assert len(RULES) >= 10


@pytest.mark.parametrize("rule", RULES, ids=lambda r: r.path.stem)
def test_required_fields(rule):
    missing = [f for f in REQUIRED if not rule.raw.get(f)]
    assert not missing, f"missing fields: {missing}"


@pytest.mark.parametrize("rule", RULES, ids=lambda r: r.path.stem)
def test_id_is_uuid(rule):
    assert str(uuid.UUID(rule.id)) == rule.id


def test_ids_and_titles_are_unique():
    for attr in ("id", "title"):
        dupes = [v for v, n in Counter(getattr(r, attr) for r in RULES).items() if n > 1]
        assert not dupes, f"duplicate {attr}: {dupes}"


@pytest.mark.parametrize("rule", RULES, ids=lambda r: r.path.stem)
def test_level(rule):
    assert rule.level in LEVELS


@pytest.mark.parametrize("rule", RULES, ids=lambda r: r.path.stem)
def test_attack_mapping(rule):
    techniques = [t for t in rule.tags if re.fullmatch(r"attack\.t\d{4}(\.\d{3})?", t)]
    tactics = [t for t in rule.tags if re.fullmatch(r"attack\.[a-z-]+", t)]
    assert techniques, "map the rule to at least one ATT&CK technique"
    assert tactics, "add the ATT&CK tactic as well"


@pytest.mark.parametrize("rule", RULES, ids=lambda r: r.path.stem)
def test_file_name_follows_convention(rule):
    category = rule.raw["logsource"].get("category")
    service = rule.raw["logsource"].get("service")
    prefix = PREFIXES.get(category) or (f"win_{service}_" if service else None)
    assert prefix, "unknown log source: add its prefix to PREFIXES"
    assert rule.path.name.startswith(prefix), f"file name should start with {prefix}"
