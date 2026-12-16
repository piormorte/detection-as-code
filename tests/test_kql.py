"""KQL output for Microsoft Sentinel and Defender XDR.

Runs only where the Kusto backend is installed (requirements-kql.txt); the main test job skips it.
"""

import re
import sys
from pathlib import Path

import pytest

pytest.importorskip("sigma.backends.kusto")

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import build_kql  # noqa: E402

XDR, SENTINEL = "dist/kql/defender_xdr.kql", "dist/kql/sentinel_securityevent.kql"
TABLES = {XDR: {"DeviceProcessEvents", "DeviceRegistryEvents"}, SENTINEL: {"SecurityEvent"}}
STRING_OP = re.compile(r'(?:contains|startswith|endswith|==|=~)\s+"((?:[^"\\]|\\.)*)"')


@pytest.fixture(scope="module")
def outputs():
    return build_kql.build()


def queries(text: str) -> dict[str, str]:
    """{rule file stem: query} from a generated .kql file."""
    found = {}
    for block in text.split("\n\n"):
        m = re.match(r"// .*\(rules/.*/([\w]+)\.yml, level \w+\)\n(.*)", block, re.S)
        if m:
            found[m.group(1)] = m.group(2)
    return found


@pytest.mark.parametrize("target", [t.file for t in build_kql.TARGETS])
def test_every_rule_is_converted_or_explained(outputs, target):
    stems = {p.stem for p in build_kql.RULE_FILES}
    converted = set(queries(outputs[target]))
    skipped = set(build_kql.UNSUPPORTED.get(target, {}))
    assert converted | skipped == stems, "a rule was dropped without a reason"
    assert not converted & skipped


@pytest.mark.parametrize("target", [t.file for t in build_kql.TARGETS])
def test_unsupported_list_is_not_stale(target):
    """Each rule listed as unsupported must really fail to convert, so the list cannot hide a working rule."""
    t = next(x for x in build_kql.TARGETS if x.file == target)
    for stem in build_kql.UNSUPPORTED.get(target, {}):
        path = next(p for p in build_kql.RULE_FILES if p.stem == stem)
        with pytest.raises(Exception):
            t.convert(path.read_text(encoding="utf-8"))


@pytest.mark.parametrize("target", [XDR, SENTINEL])
def test_queries_use_the_expected_tables(outputs, target):
    for stem, q in queries(outputs[target]).items():
        assert q.split("\n", 1)[0].strip() in TABLES[target], stem


@pytest.mark.parametrize("target", [XDR, SENTINEL])
def test_no_wildcards_inside_kql_strings(outputs, target):
    """KQL string operators take literal text. A '*' left over from a Sigma wildcard silently never matches
    (this caught a real bug in the Run key rule)."""
    for stem, q in queries(outputs[target]).items():
        for literal in STRING_OP.findall(q):
            assert "*" not in literal and "?" not in literal, f"{stem}: {literal}"


def test_sentinel_queries_filter_on_event_id(outputs):
    for stem, q in queries(outputs[SENTINEL]).items():
        assert "EventID ==" in q, stem


def test_sentinel_field_names_per_event(outputs):
    q = queries(outputs[SENTINEL])
    assert "EventID == 4657" in q["registry_set_win_run_key"]
    assert "ProcessName startswith" in q["registry_set_win_run_key"]
    assert "NewProcessName" not in q["registry_set_win_run_key"]  # only exists in 4688
    assert "EventID == 4688" in q["proc_creation_win_certutil_download"]
    assert "NewProcessName endswith" in q["proc_creation_win_certutil_download"]
    assert 'EventSourceName =~ "Microsoft-Windows-Eventlog"' in q["win_security_audit_log_cleared"]


def test_xdr_system_account_filter_uses_the_domain(outputs):
    q = queries(outputs[XDR])["proc_creation_win_schtasks_create"]
    assert 'AccountDomain contains "AUTHORI"' in q and "AccountName" not in q


def test_generated_files_are_up_to_date(outputs):
    for rel, content in outputs.items():
        assert (ROOT / rel).read_text(encoding="utf-8") == content, f"run python tools/build_kql.py ({rel})"
