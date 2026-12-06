"""`.leakscanignore`: gitignore-style path patterns (simple subset)."""

from __future__ import annotations

import fnmatch
from pathlib import Path


class IgnoreRules:
    def __init__(self, patterns: list[str] | None = None) -> None:
        self.patterns = [p for p in (patterns or []) if p]

    @classmethod
    def from_file(cls, path: Path) -> IgnoreRules:
        if not path.is_file():
            return cls()
        lines = path.read_text(encoding="utf-8").splitlines()
        pats = [ln.strip() for ln in lines if ln.strip() and not ln.strip().startswith("#")]
        return cls(pats)

    def matches(self, rel_path: str) -> bool:
        """rel_path is a POSIX path relative to the scan root."""
        parts = rel_path.split("/")
        for pat in self.patterns:
            anchored = pat.startswith("/")
            body = pat.strip("/")
            dir_only = pat.endswith("/")
            if "/" in body or anchored:
                # Pattern with a slash: match from the root, either the file or a parent dir.
                for i in range(1, len(parts) + 1):
                    candidate = "/".join(parts[:i])
                    is_last = i == len(parts)
                    if dir_only and is_last:
                        continue
                    if fnmatch.fnmatchcase(candidate, body):
                        return True
            else:
                for i, part in enumerate(parts):
                    is_last = i == len(parts) - 1
                    if dir_only and is_last:
                        continue
                    if fnmatch.fnmatchcase(part, body):
                        return True
        return False
