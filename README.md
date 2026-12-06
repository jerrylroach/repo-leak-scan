# repo-leak-scan

Scan a git repository's working tree, and optionally every commit in its
history, for things that should never be published: personal emails, UUIDs,
absolute home paths, API tokens, private keys, invisible control characters,
and any strings you list in your own denylist. Reports show a redacted excerpt
only, never the full secret.

## Problem

Secrets and internal names slip into repositories, and deleting them in a
later commit does not remove them from history. Before open-sourcing a repo you
need to know what is in the tree and what has ever been in the tree.

```mermaid
flowchart LR
    T[working tree<br/>git ls-files] --> D[detectors + denylist]
    H[git log -p --all<br/>streamed] --> D
    I[.leakscanignore] --> D
    D --> R[redact: first 3 + last 2]
    R --> O[text or JSON, exit 0/1/2]
```

## Setup

1. `python3.13 -m venv .venv && . .venv/bin/activate`
2. `pip install -e ".[dev]"`
3. `repo-leak-scan --history .`

## Usage

```
repo-leak-scan [PATH] [--history] [--denylist FILE] [--ignore-file FILE] [--json] [--selftest]
```

Output lines look like `path:line: rule: excerpt [commit sha]`. Exit codes:
0 clean, 1 hits found, 2 usage error.

## Options and files (each documented once)

| Item | Meaning |
| --- | --- |
| `PATH` | Repository root, default `.`. A non-git directory is walked directly. |
| `--history` | Also scan lines added by every commit on every ref. Needs a git repo. |
| `--denylist FILE` | Your regexes, one per line, matched case-insensitively. `#` comments and blank lines ignored. Never shipped; see `denylist.example.txt` for the format. |
| `--ignore-file FILE` | Alternative to `PATH/.leakscanignore`. |
| `--json` | Output `{"count": n, "hits": [{path, line, rule, excerpt, commit}]}`. |
| `--selftest` | Check every built-in detector fires and redacts; exit 0 on success. |
| `.leakscanignore` | gitignore-style subset: `#` comments, `name`, `*.ext`, `dir/`, `path/to/file`, `/anchored`. Applies to tree and history. |

Built-in rules: `email`, `uuid`, `home-path`, `github-token`, `aws-access-key`,
`bearer-token`, `generic-secret` (value of 20+ chars with entropy of at least
3.5 after `token`/`secret`/`key`/`password`), `private-key-header`,
`control-char` (bidi overrides, zero-width characters, BOM), and `denylist`.

## Design decisions

- No config file and no network: a single command whose behavior is fully set
  by flags, so it is easy to run in CI. No credentials are involved.
- Redaction is applied where hits are created, so no output path can print a
  full match. Matches of 10 characters or fewer are fully masked, since showing
  3 + 2 characters would reveal most of them. Control characters and key
  headers are not secrets; they are reported by code point or header text.
- History is streamed from `git log --all -p -U0` line by line, so memory use
  does not grow with repository size. Only added lines are scanned.
- The tree scan uses `git ls-files --cached --others --exclude-standard`, so
  `.gitignore`d files such as virtualenvs are skipped.
- The detectors' own source necessarily contains patterns such as home-path
  prefixes, so this repo's `.leakscanignore` skips it and `repo-leak-scan .`
  is clean.
- Detection is deliberately generic and noisy-leaning (an email is a hit);
  tune with `.leakscanignore`.
