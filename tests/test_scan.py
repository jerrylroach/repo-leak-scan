from __future__ import annotations

import json
from pathlib import Path

import pytest

from conftest import BIDI, FAKE_AWS, FAKE_GENERIC, FAKE_GH, Repo
from repo_leak_scan.cli import main
from repo_leak_scan.redact import redact


def run(capsys: pytest.CaptureFixture[str], *args: str) -> tuple[int, str, str]:
    code = main(list(args))
    cap = capsys.readouterr()
    return code, cap.out, cap.err


def test_tree_hit_and_redaction(repo: Repo, capsys: pytest.CaptureFixture[str]) -> None:
    repo.write("app.py", f"TOKEN = '{FAKE_GH}'\naws = '{FAKE_AWS}'\n")
    repo.commit()
    code, out, err = run(capsys, str(repo.path))
    assert code == 1
    assert "app.py:1: github-token: ghp****" in out
    assert "app.py:2: aws-access-key" in out
    for secret in (FAKE_GH, FAKE_AWS):
        assert secret not in out + err
    code, out, _ = run(capsys, "--json", str(repo.path))
    assert code == 1
    data = json.loads(out)
    assert data["count"] == len(data["hits"]) >= 2
    assert FAKE_GH not in out
    assert FAKE_GH[:3] + "****" + FAKE_GH[-2:] in {h["excerpt"] for h in data["hits"]}


def test_redact_function() -> None:
    assert redact("abcdefghijkl") == "abc****kl"
    assert redact("short") == "****"
    assert "mnopqrstuvwx" not in redact("abcdefghijklmnopqrstuvwx")


def test_clean_repo_exits_zero(repo: Repo, capsys: pytest.CaptureFixture[str]) -> None:
    repo.write("a.txt", "nothing to see\n")
    repo.commit()
    code, out, err = run(capsys, "--history", str(repo.path))
    assert code == 0
    assert out == ""
    assert "clean" in err


def test_history_only_hit(repo: Repo, capsys: pytest.CaptureFixture[str]) -> None:
    repo.write("cfg.txt", f"api_key = '{FAKE_GENERIC}'\n")
    sha = repo.commit("add secret")
    repo.write("cfg.txt", "api_key = from_env\n")
    repo.commit("remove secret")
    assert run(capsys, str(repo.path))[0] == 0  # gone from the tree
    code, out, _ = run(capsys, "--history", str(repo.path))
    assert code == 1
    assert "cfg.txt:1: generic-secret" in out
    assert f"[commit {sha[:12]}]" in out
    assert FAKE_GENERIC not in out


def test_history_scans_other_branches(repo: Repo, capsys: pytest.CaptureFixture[str]) -> None:
    repo.write("a.txt", "x\n")
    repo.commit()
    repo.git("checkout", "-q", "-b", "side")
    repo.write("b.txt", f"k = {FAKE_AWS}\n")
    repo.commit()
    repo.git("checkout", "-q", "main")
    code, out, _ = run(capsys, "--history", str(repo.path))
    assert code == 1
    assert "b.txt:1: aws-access-key" in out


def test_bidi_control_character(repo: Repo, capsys: pytest.CaptureFixture[str]) -> None:
    repo.write("evil.py", f"is_admin = 'user{BIDI}x'\n")
    repo.commit()
    code, out, _ = run(capsys, str(repo.path))
    assert code == 1
    assert "evil.py:1: control-char: U+202E" in out
    assert BIDI not in out


def test_builtin_detectors(repo: Repo, capsys: pytest.CaptureFixture[str]) -> None:
    home = "/Us" + "ers/jdoe/x"
    repo.write(
        "misc.txt",
        "mail me at jane" + "@" + "corp.example.test\n"
        "id 123e4567-e89b-12d3-" + "a456-426614174000\n"
        f"cd {home}\n"
        "-----BEGIN OPENSSH PRIV" + "ATE KEY-----\n"
        "Authorization: Bea" + "rer abcdEFGH1234ijklMNOP5678qrst\n"
        "password = 'aaaaaaaaaaaaaaaaaaaaaaaa'\n",  # low entropy: no hit
    )
    repo.commit()
    _, out, _ = run(capsys, "--json", str(repo.path))
    rules = {h["rule"] for h in json.loads(out)["hits"]}
    assert rules == {
        "email",
        "uuid",
        "home-path",
        "private-key-header",
        "bearer-token",
    }


def test_denylist_case_insensitive(
    repo: Repo, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo.write("notes.md", "Shipped for ACME-Corp last week\nand for acme-corp too\n")
    repo.commit()
    deny = tmp_path / "deny.txt"
    deny.write_text("# comment\n\nacme-corp\n", encoding="utf-8")
    assert run(capsys, str(repo.path))[0] == 0
    code, out, _ = run(capsys, "--denylist", str(deny), str(repo.path))
    assert code == 1
    assert "notes.md:1: denylist" in out
    assert "notes.md:2: denylist" in out
    assert "ACME-Corp" not in out


def test_ignore_file(repo: Repo, capsys: pytest.CaptureFixture[str]) -> None:
    repo.write("keep.py", f"k = '{FAKE_AWS}'\n")
    repo.write("vendor/lib.py", f"k = '{FAKE_AWS}'\n")
    repo.write("gen.txt", f"k = '{FAKE_AWS}'\n")
    repo.commit()
    _, out, _ = run(capsys, "--history", "--json", str(repo.path))
    assert {h["path"] for h in json.loads(out)["hits"]} == {"keep.py", "vendor/lib.py", "gen.txt"}
    repo.write(".leakscanignore", "# skip\nvendor/\n*.txt\n")
    code, out, _ = run(capsys, "--history", "--json", str(repo.path))
    assert code == 1
    assert {h["path"] for h in json.loads(out)["hits"]} == {"keep.py"}


def test_untracked_but_gitignored_is_skipped(
    repo: Repo, capsys: pytest.CaptureFixture[str]
) -> None:
    repo.write(".gitignore", "ignored.txt\n")
    repo.write("ignored.txt", f"k = '{FAKE_AWS}'\n")
    repo.commit()
    assert run(capsys, str(repo.path))[0] == 0


def test_non_git_directory(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / "f.txt").write_text(f"k = '{FAKE_AWS}'\n", encoding="utf-8")
    assert run(capsys, str(tmp_path))[0] == 1
    code, _, err = run(capsys, "--history", str(tmp_path))
    assert code == 2
    assert "git repository" in err


def test_usage_errors(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert run(capsys, str(tmp_path / "missing"))[0] == 2
    assert run(capsys, "--denylist", str(tmp_path / "nope.txt"), str(tmp_path))[0] == 2
    bad = tmp_path / "bad.txt"
    bad.write_text("(unclosed\n", encoding="utf-8")
    code, _, err = run(capsys, "--denylist", str(bad), str(tmp_path))
    assert code == 2
    assert "invalid regex" in err
    with pytest.raises(SystemExit) as exc:
        main(["--bogus-flag"])
    assert exc.value.code == 2


def test_selftest(capsys: pytest.CaptureFixture[str]) -> None:
    code, out, _ = run(capsys, "--selftest")
    assert code == 0
    assert "ok" in out


def test_example_denylist_compiles() -> None:
    from repo_leak_scan.detectors import load_denylist

    root = Path(__file__).resolve().parent.parent
    assert len(load_denylist(root / "denylist.example.txt")) >= 2
