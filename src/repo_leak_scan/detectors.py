"""Built-in generic detectors plus user denylist loading."""

from __future__ import annotations

import math
import re
import unicodedata
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Match:
    rule: str
    text: str  # the raw match; must be redacted before it leaves the process
    redact: bool = True


class DenylistError(ValueError):
    pass


_EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}")
_UUID = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)
_HOME = re.compile(r"(?:/Users|/home)/[A-Za-z0-9._-]+")
_GITHUB = re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})")
_AWS = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
_BEARER = re.compile(r"\b[Bb]earer\s+([A-Za-z0-9._~+/=-]{20,})")
_PRIVATE_KEY = re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----")
_GENERIC = re.compile(
    r"""(?ix)
    (?:token|secret|key|passwd|password|credential)\w*
    ["']?\s*[:=]\s*["']?
    ([A-Za-z0-9+/_=-]{20,})
    """
)
# Bidi controls, zero-width characters, BOM and other invisible format characters.
_CONTROL = re.compile("[​-‏‪-‮⁠-⁤⁦-⁩؜﻿]")

MIN_ENTROPY = 3.5


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts: dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(value)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def describe_control(ch: str) -> str:
    name = unicodedata.name(ch, "FORMAT CHARACTER")
    return f"U+{ord(ch):04X} {name}"


def scan_line(line: str) -> Iterator[Match]:
    """Yield built-in detector matches for one line."""
    for m in _EMAIL.finditer(line):
        yield Match("email", m.group(0))
    for m in _UUID.finditer(line):
        yield Match("uuid", m.group(0))
    for m in _HOME.finditer(line):
        yield Match("home-path", m.group(0))
    for m in _GITHUB.finditer(line):
        yield Match("github-token", m.group(0))
    for m in _AWS.finditer(line):
        yield Match("aws-access-key", m.group(0))
    for m in _BEARER.finditer(line):
        yield Match("bearer-token", m.group(1))
    for m in _PRIVATE_KEY.finditer(line):
        yield Match("private-key-header", m.group(0), redact=False)
    for m in _GENERIC.finditer(line):
        value = m.group(1)
        if shannon_entropy(value) >= MIN_ENTROPY:
            yield Match("generic-secret", value)
    for m in _CONTROL.finditer(line):
        yield Match("control-char", describe_control(m.group(0)), redact=False)


def load_denylist(path: Path) -> list[re.Pattern[str]]:
    """Load case-insensitive regexes, one per line; # comments and blanks skipped."""
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise DenylistError(f"cannot read denylist {path}: {exc.strerror}") from exc
    patterns: list[re.Pattern[str]] = []
    for lineno, line in enumerate(raw.splitlines(), 1):
        text = line.strip()
        if not text or text.startswith("#"):
            continue
        try:
            patterns.append(re.compile(text, re.IGNORECASE))
        except re.error as exc:
            raise DenylistError(f"{path}:{lineno}: invalid regex: {exc}") from exc
    return patterns


def scan_denylist(line: str, patterns: list[re.Pattern[str]]) -> Iterator[Match]:
    for pat in patterns:
        for m in pat.finditer(line):
            if m.group(0):
                yield Match("denylist", m.group(0))
