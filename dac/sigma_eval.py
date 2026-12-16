"""A small Sigma evaluator used to unit-test detection rules against sample events.

It covers the subset of the Sigma specification these rules use:

* selections as a map (every field must match) or a list of maps (any map may match)
* a list of values for one field means "any of them", or "all of them" with ``|all``
* modifiers: ``contains``, ``startswith``, ``endswith``, ``all``, ``re``, ``windash``
* ``*`` and ``?`` wildcards in plain values, ``\\*`` and ``\\?`` for literal characters
* ``null`` values (the field must be missing or empty)
* conditions with ``and``, ``or``, ``not``, parentheses, ``1 of x*``, ``all of x*`` and ``them``

String matching is case-insensitive, as the Sigma specification requires.
It is a test harness, not a SIEM: production queries come from pySigma (see ``tools/``).
"""

from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

import yaml

SUPPORTED_MODIFIERS = {"contains", "startswith", "endswith", "all", "re", "windash"}
# Characters Windows accepts in front of a command-line flag, as the Sigma windash modifier defines them.
WINDASH_CHARS = ["-", "/", "–", "—", "―"]


class SigmaEvalError(ValueError):
    """Raised when a rule uses something this evaluator does not support."""


@dataclass
class Rule:
    path: Path
    title: str
    id: str
    level: str
    tags: list[str]
    detection: dict[str, Any]
    raw: dict[str, Any] = field(repr=False)

    @property
    def condition(self) -> str:
        cond = self.detection["condition"]
        if isinstance(cond, list):
            return " or ".join(f"({c})" for c in cond)
        return cond

    @property
    def selections(self) -> dict[str, Any]:
        return {k: v for k, v in self.detection.items() if k != "condition"}

    def matches(self, event: dict[str, Any]) -> bool:
        results = {name: _match_selection(sel, event) for name, sel in self.selections.items()}
        return _ConditionParser(self.condition, results).parse()


def load_rule(path: Path) -> Rule:
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    return Rule(
        path=path,
        title=raw["title"],
        id=raw["id"],
        level=raw["level"],
        tags=raw.get("tags", []),
        detection=raw["detection"],
        raw=raw,
    )


def load_rules(root: Path) -> list[Rule]:
    return [load_rule(p) for p in sorted(root.rglob("*.yml"))]


# --- selections -------------------------------------------------------------


def _match_selection(selection: Any, event: dict[str, Any]) -> bool:
    if isinstance(selection, dict):
        return all(_match_field(key, expected, event) for key, expected in selection.items())
    if isinstance(selection, list):
        if all(isinstance(item, dict) for item in selection):
            return any(_match_selection(item, event) for item in selection)
        # A plain list of strings is a keyword search over every field value.
        haystack = " ".join(str(v) for v in event.values()).lower()
        return any(str(word).lower() in haystack for word in selection)
    raise SigmaEvalError(f"unsupported selection type: {type(selection).__name__}")


def _match_field(key: str, expected: Any, event: dict[str, Any]) -> bool:
    name, *modifiers = key.split("|")
    unknown = set(modifiers) - SUPPORTED_MODIFIERS
    if unknown:
        raise SigmaEvalError(f"unsupported modifier(s) {sorted(unknown)} in '{key}'")

    value = event.get(name)
    values = expected if isinstance(expected, list) else [expected]

    if expected is None:
        return value in (None, "")
    if value is None:
        return False

    match_one = _value_matcher(modifiers)
    combine: Callable[[Any], bool] = all if "all" in modifiers else any
    return combine(match_one(str(value), v) for v in values)


def _value_matcher(modifiers: list[str]) -> Callable[[str, Any], bool]:
    if "re" in modifiers:
        return lambda actual, pattern: re.search(str(pattern), actual) is not None

    def matcher(actual: str, expected: Any) -> bool:
        if isinstance(expected, (int, float)) and not isinstance(expected, bool):
            return actual == str(expected)
        variants = _windash_variants(str(expected)) if "windash" in modifiers else [str(expected)]
        return any(
            re.fullmatch(_wrap(_glob_to_regex(v), modifiers), actual, flags=re.IGNORECASE | re.DOTALL)
            for v in variants
        )

    return matcher


def _wrap(regex: str, modifiers: list[str]) -> str:
    # The wildcards added by a modifier are added to the regex, after the value's own
    # wildcards were parsed, so a value that ends in a backslash is not read as an escape.
    if "contains" in modifiers:
        return f".*{regex}.*"
    if "startswith" in modifiers:
        return f"{regex}.*"
    if "endswith" in modifiers:
        return f".*{regex}"
    return regex


def _windash_variants(value: str) -> list[str]:
    # Replace a dash that starts a flag (" -x" or a leading "-x") with every allowed dash character.
    pattern = re.compile(r"(^|\s)-")
    if not pattern.search(value):
        return [value]
    return [pattern.sub(lambda m, c=c: m.group(1) + c, value) for c in WINDASH_CHARS]


def _glob_to_regex(pattern: str) -> str:
    regex = []
    i = 0
    while i < len(pattern):
        ch = pattern[i]
        if ch == "\\" and i + 1 < len(pattern) and pattern[i + 1] in "*?":
            regex.append(re.escape(pattern[i + 1]))
            i += 2
            continue
        if ch == "*":
            regex.append(".*")
        elif ch == "?":
            regex.append(".")
        else:
            regex.append(re.escape(ch))
        i += 1
    return "".join(regex)


# --- conditions -------------------------------------------------------------

_TOKEN = re.compile(r"\s*(\(|\)|[A-Za-z0-9_*]+)")


class _ConditionParser:
    """Recursive-descent parser: or < and < not < atom."""

    def __init__(self, text: str, results: dict[str, bool]):
        self.tokens = self._tokenize(text)
        self.pos = 0
        self.results = results

    @staticmethod
    def _tokenize(text: str) -> list[str]:
        tokens, pos = [], 0
        text = text.strip()
        while pos < len(text):
            m = _TOKEN.match(text, pos)
            if not m:
                raise SigmaEvalError(f"cannot parse condition near: {text[pos:]!r}")
            tokens.append(m.group(1))
            pos = m.end()
        return tokens

    def parse(self) -> bool:
        result = self._or()
        if self.pos != len(self.tokens):
            raise SigmaEvalError(f"unexpected token {self.tokens[self.pos]!r} in condition")
        return result

    def _peek(self) -> str | None:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def _take(self) -> str:
        token = self._peek()
        if token is None:
            raise SigmaEvalError("condition ended unexpectedly")
        self.pos += 1
        return token

    def _or(self) -> bool:
        result = self._and()
        while self._peek() == "or":
            self._take()
            rhs = self._and()
            result = result or rhs
        return result

    def _and(self) -> bool:
        result = self._not()
        while self._peek() == "and":
            self._take()
            rhs = self._not()
            result = result and rhs
        return result

    def _not(self) -> bool:
        if self._peek() == "not":
            self._take()
            return not self._not()
        return self._atom()

    def _atom(self) -> bool:
        token = self._take()
        if token == "(":
            result = self._or()
            if self._take() != ")":
                raise SigmaEvalError("missing closing parenthesis")
            return result
        if token in ("1", "all") and self._peek() == "of":
            self._take()
            target = self._take()
            names = self._resolve(target)
            values = [self.results[n] for n in names]
            return any(values) if token == "1" else all(values)
        if token not in self.results:
            raise SigmaEvalError(f"condition references unknown selection {token!r}")
        return self.results[token]

    def _resolve(self, target: str) -> list[str]:
        if target == "them":
            names = list(self.results)
        else:
            names = [n for n in self.results if fnmatch.fnmatchcase(n, target)]
        if not names:
            raise SigmaEvalError(f"'{target}' matches no selection")
        return names
