"""Command-line interface. Exit codes: 0 clean, 1 hits, 2 usage error."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import NoReturn

from repo_leak_scan import __version__
from repo_leak_scan.detectors import DenylistError, load_denylist
from repo_leak_scan.ignore import IgnoreRules
from repo_leak_scan.scanner import (
    IGNORE_FILE,
    GitError,
    Hit,
    is_git_repo,
    scan_history,
    scan_tree,
)
from repo_leak_scan.selftest import run_selftest


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        self.print_usage(sys.stderr)
        self.exit(2, f"repo-leak-scan: error: {message}\n")


def build_parser() -> argparse.ArgumentParser:
    p = _Parser(
        prog="repo-leak-scan",
        description="Scan a repository's working tree (and optionally all git history) "
        "for secrets and forbidden strings. Matches are always redacted.",
    )
    p.add_argument("path", nargs="?", default=".", type=Path, help="repository root (default: .)")
    p.add_argument("--history", action="store_true", help="also scan every commit's added lines")
    p.add_argument("--denylist", type=Path, help="file of case-insensitive regexes, one per line")
    p.add_argument("--ignore-file", type=Path, help=f"ignore file (default: <path>/{IGNORE_FILE})")
    p.add_argument("--json", action="store_true", help="machine-readable output")
    p.add_argument("--selftest", action="store_true", help="verify built-in detectors and exit")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def _fail(msg: str) -> int:
    print(f"repo-leak-scan: error: {msg}", file=sys.stderr)
    return 2


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if args.selftest:
        failures = run_selftest()
        for f in failures:
            print(f"selftest FAIL: {f}", file=sys.stderr)
        print("selftest: " + ("FAILED" if failures else "ok"))
        return 1 if failures else 0

    root: Path = args.path
    if not root.is_dir():
        return _fail(f"not a directory: {root}")
    try:
        denylist = load_denylist(args.denylist) if args.denylist else []
    except DenylistError as exc:
        return _fail(str(exc))
    ignore_path = args.ignore_file or root / IGNORE_FILE
    if args.ignore_file and not args.ignore_file.is_file():
        return _fail(f"cannot read ignore file: {args.ignore_file}")
    rules = IgnoreRules.from_file(ignore_path)

    if args.history and not is_git_repo(root):
        return _fail(f"--history needs a git repository: {root}")

    hits: list[Hit] = list(scan_tree(root, rules, denylist))
    if args.history:
        try:
            hits.extend(scan_history(root, rules, denylist))
        except GitError as exc:
            return _fail(f"git failed: {exc}")

    if args.json:
        print(json.dumps({"count": len(hits), "hits": [h.as_dict() for h in hits]}, indent=2))
    else:
        for h in hits:
            where = f" [commit {h.commit}]" if h.commit else ""
            print(f"{h.path}:{h.line}: {h.rule}: {h.excerpt}{where}")
        print(f"{len(hits)} hit(s)" if hits else "clean", file=sys.stderr)
    return 1 if hits else 0
