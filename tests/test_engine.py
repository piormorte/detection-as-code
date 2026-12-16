"""Unit tests for the evaluator itself, so a passing rule test means the rule is right."""

from pathlib import Path

import pytest

from dac.sigma_eval import Rule, SigmaEvalError


def rule(detection):
    return Rule(path=Path("x.yml"), title="t", id="i", level="low", tags=[], detection=detection, raw={})


@pytest.mark.parametrize(
    ("key", "expected", "value", "result"),
    [
        ("F", "abc", "ABC", True),
        ("F", "abc", "abcd", False),
        ("F", "a*c", "abbbc", True),
        ("F", "a?c", "abc", True),
        ("F", r"a\*c", "a*c", True),
        ("F", r"a\*c", "abc", False),
        ("F|contains", "bc", "abcd", True),
        ("F|startswith", "ab", "abcd", True),
        ("F|startswith", "bc", "abcd", False),
        ("F|endswith", r"\cmd.exe", r"C:\Windows\cmd.exe", True),
        ("F|contains", "\\Run\\", r"HKCU\Software\Run\Value", True),
        ("F|contains", ["x", "cd"], "abcd", True),
        ("F|contains|all", ["ab", "cd"], "abcd", True),
        ("F|contains|all", ["ab", "zz"], "abcd", False),
        ("F|re", r"^a.c$", "abc", True),
        ("F|windash|contains", " -enc ", "ps /enc X", True),
        ("F|windash|contains", " -enc ", "ps \u2013enc X", True),
        ("F", 4720, "4720", True),
        ("F", 4720, "47201", False),
    ],
)
def test_modifiers(key, expected, value, result):
    assert rule({"sel": {key: expected}, "condition": "sel"}).matches({"F": value}) is result


def test_missing_field_does_not_match():
    assert not rule({"sel": {"F|contains": "a"}, "condition": "sel"}).matches({"G": "a"})


def test_null_means_missing_or_empty():
    r = rule({"sel": {"F": None}, "condition": "sel"})
    assert r.matches({}) and r.matches({"F": ""}) and not r.matches({"F": "x"})


def test_list_of_maps_is_or():
    r = rule({"sel": [{"A": "1"}, {"B": "2"}], "condition": "sel"})
    assert r.matches({"B": "2"}) and not r.matches({"A": "2"})


@pytest.mark.parametrize(
    ("condition", "result"),
    [
        ("a and b", False),
        ("a or b", True),
        ("a and not b", True),
        ("not (a or b)", False),
        ("1 of sel_*", True),
        ("all of sel_*", False),
        ("1 of them", True),
        ("all of them", False),
        ("a and (b or sel_x)", True),
    ],
)
def test_conditions(condition, result):
    detection = {"a": {"F": "1"}, "b": {"F": "2"}, "sel_x": {"F": "1"}, "sel_y": {"F": "3"}, "condition": condition}
    assert rule(detection).matches({"F": "1"}) is result


def test_unknown_selection_is_an_error():
    with pytest.raises(SigmaEvalError):
        rule({"sel": {"F": "1"}, "condition": "nope"}).matches({"F": "1"})


def test_unknown_modifier_is_an_error():
    with pytest.raises(SigmaEvalError):
        rule({"sel": {"F|base64offset": "1"}, "condition": "sel"}).matches({"F": "1"})
