"""Tree and history scanning. History is streamed from `git log -p`."""

from __future__ import annotations

import re
import subprocess
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

from repo_leak_scan.detectors import Match, scan_denylist, scan_line
from repo_leak_scan.ignore import IgnoreRules
from repo_leak_scan.redact import redact

IGNORE_FILE = ".leakscanignore"
_HUNK = re.compile(r"^@@ -\S+ \+(\d+)(?:,\d+)? @@")
_COMMIT_MARK = "\x01COMMIT "


@dataclass(frozen=True)
class Hit:
    path: str
    line: int
    rule: str
    excerpt: str
    commit: str | None = None

    def as_dict(self) -> dict[str, object]:
        return {
            "path": self.path,
            "line": self.line,
            "rule": self.rule,
            "excerpt": self.excerpt,
            "commit": self.commit,
        }


class GitError(RuntimeError):
    pass


def _git(root: Path, *args: str) -> subprocess.Popen[bytes]:
    return subprocess.Popen(
        ["git", "-c", "core.quotepath=off", "-C", str(root), *args],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )


def is_git_repo(root: Path) -> bool:
    proc = _git(root, "rev-parse", "--git-dir")
    proc.communicate()
    return proc.returncode == 0


def check_line(
    line: str, path: str, lineno: int, denylist: list[re.Pattern[str]], commit: str | None = None
) -> Iterator[Hit]:
    matches: list[Match] = [*scan_line(line), *scan_denylist(line, denylist)]
    for m in matches:
        excerpt = redact(m.text) if m.redact else m.text
        yield Hit(path, lineno, m.rule, excerpt, commit)


def _tree_files(root: Path) -> Iterator[str]:
    """Yield POSIX relative paths: tracked + untracked-not-ignored in git, else a walk."""
    if is_git_repo(root):
        proc = _git(root, "ls-files", "-z", "--cached", "--others", "--exclude-standard")
        assert proc.stdout is not None
        data = proc.stdout.read()
        proc.wait()
        for raw in data.split(b"\0"):
            if raw:
                yield raw.decode("utf-8", "replace")
        return
    for p in sorted(root.rglob("*")):
        if ".git" in p.relative_to(root).parts:
            continue
        if p.is_file():
            yield p.relative_to(root).as_posix()


def scan_tree(root: Path, rules: IgnoreRules, denylist: list[re.Pattern[str]]) -> Iterator[Hit]:
    for rel in _tree_files(root):
        if rules.matches(rel):
            continue
        path = root / rel
        if path.is_symlink() or not path.is_file():
            continue
        try:
            with path.open("rb") as fh:
                if b"\0" in fh.read(8192):
                    continue  # binary
                fh.seek(0)
                for lineno, raw in enumerate(fh, 1):
                    text = raw.decode("utf-8", "replace").rstrip("\r\n")
                    yield from check_line(text, rel, lineno, denylist)
        except OSError:
            continue


def scan_history(root: Path, rules: IgnoreRules, denylist: list[re.Pattern[str]]) -> Iterator[Hit]:
    """Scan every added line in every commit reachable from any ref, streaming."""
    proc = _git(
        root,
        "log",
        "--all",
        "-p",
        "-U0",
        "--no-color",
        "--no-ext-diff",
        "--no-renames",
        f"--format={_COMMIT_MARK}%H",
    )
    assert proc.stdout is not None
    commit = ""
    path: str | None = None
    skip = False
    lineno = 0
    for raw in proc.stdout:
        line = raw.decode("utf-8", "replace").rstrip("\r\n")
        if line.startswith(_COMMIT_MARK):
            commit = line[len(_COMMIT_MARK) :][:12]
            path = None
            continue
        if line.startswith("diff --git "):
            path = None
            continue
        if line.startswith("+++ "):
            target = line[4:].split("\t")[0]
            if target == "/dev/null":
                path = None
            else:
                path = target[2:] if target.startswith("b/") else target
                skip = rules.matches(path)
            continue
        if line.startswith("--- "):
            continue
        m = _HUNK.match(line)
        if m:
            lineno = int(m.group(1))
            continue
        if path is not None and not skip and line.startswith("+"):
            yield from check_line(line[1:], path, lineno, denylist, commit)
            lineno += 1
        elif line.startswith("+"):
            lineno += 1
    err = proc.stderr.read() if proc.stderr else b""
    if proc.wait() != 0:
        msg = err.decode("utf-8", "replace").strip()
        # An empty repository has no history; that is not an error.
        if "does not have any commits" in msg:
            return
        raise GitError(msg or "git log failed")
