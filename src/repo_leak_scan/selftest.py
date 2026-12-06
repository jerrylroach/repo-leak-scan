"""`--selftest`: prove every built-in detector fires and redaction holds."""

from __future__ import annotations

import re

from repo_leak_scan.scanner import check_line

# Samples are assembled from fragments so that this file never contains a
# full match of its own rules.
_SAMPLES: dict[str, str] = {
    "email": "contact: jane.doe" + "@" + "mail.example.test",
    "uuid": "id 123e4567-e89b-12d3-" + "a456-426614174000",
    "home-path": "cd /Us" + "ers/jdoe/project",
    "github-token": "t = ghp" + "_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8",
    "aws-access-key": "id = AK" + "IA" + "ABCDEFGHIJKLMNOP",
    "bearer-token": "Authorization: Bea" + "rer " + "abcdEFGH1234ijklMNOP5678qrst",
    "private-key-header": "-----BEGIN RSA PRIV" + "ATE KEY-----",
    "generic-secret": "api_" + "key = 'k9Xv2Qm7Lp4Rt8Wz1Ns5Bd3Hf6Jc0Ya'",
    "control-char": "name = 'abc" + chr(0x202E) + "def'",
    "denylist": "belongs to Acme-Corp",
}


def run_selftest() -> list[str]:
    """Return a list of failure messages (empty means pass)."""
    failures: list[str] = []
    deny = [re.compile("acme-corp", re.IGNORECASE)]
    for rule, sample in _SAMPLES.items():
        hits = list(check_line(sample, "sample", 1, deny))
        rules = {h.rule for h in hits}
        if rule not in rules:
            failures.append(f"detector {rule!r} did not fire")
        if rule not in ("private-key-header", "control-char"):
            for h in hits:
                if h.rule == rule and h.excerpt in sample:
                    failures.append(f"detector {rule!r} leaked an unredacted excerpt")
    return failures
