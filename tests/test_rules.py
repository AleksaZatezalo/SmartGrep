"""Tests for `smartgrep.rules`: unique rule ids, rewriting rule files, staging, choosing rule
directories, and syncing the pinned pack with git.

The sync tests use a throwaway local git repository, never the network. The one test that fires
rules for real is marked ``opengrep``.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

from smartgrep.rules import (
    RulesError, checkout_head, rewrite_ids, select_rule_dirs, stage_rules, sync_rules, unique_id,
)
from smartgrep.scanner import parse_results, run_opengrep

# ------------------------------------------------------------------- unique ids


def test_unique_id_is_the_registry_style_path_for_nested_rules_and_plain_for_direct_files(tmp_path):
    root = tmp_path / "opengrep-rules" / "python"
    assert unique_id(root, root / "flask" / "security" / "x.yaml", "os-system") == "python.flask.security.os-system"
    assert unique_id(root, root / "top.yaml", "os-system") == "os-system"


# ------------------------------------------------------------------ rewrite_ids

RULES = """\
rules:
  - id: first-rule
    languages: [python]
    message: m
    severity: INFO
    pattern: foo(...)
  - id: 'quoted-rule'
    languages: [python]
    message: m
    severity: INFO
    pattern: bar(...)
"""


def test_rewrite_changes_only_the_rule_level_ids():
    new, n, ok = rewrite_ids(RULES, lambda rid: f"pkg.{rid}")
    assert ok and n == 2
    assert "  - id: pkg.first-rule" in new and "  - id: pkg.quoted-rule" in new
    assert new.replace("pkg.", "").replace("'quoted-rule'", "quoted-rule") == RULES.replace("'quoted-rule'", "quoted-rule")


def test_rewrite_leaves_patterns_that_contain_rule_ids_alone():
    # Pack rules that lint other rule files embed "- id: $ID" inside their patterns.
    text = (
        "rules:\n  - id: lints-rules\n    languages: [yaml]\n    message: m\n    severity: INFO\n"
        "    pattern: |\n      rules:\n        - id: $ID\n          message: ...\n"
    )
    new, n, ok = rewrite_ids(text, lambda rid: "pkg." + rid)
    assert ok and n == 1
    assert "  - id: pkg.lints-rules" in new and "        - id: $ID\n" in new


def test_rewrite_quotes_ids_that_would_not_survive_as_plain_yaml():
    new, _, ok = rewrite_ids("rules:\n  - id: a\n    pattern: x\n", lambda rid: "yes")
    assert ok and yaml.safe_load(new)["rules"][0]["id"] == "yes"  # not the boolean True


def test_rewrite_ignores_files_that_are_not_rule_files_and_survives_garbage():
    assert rewrite_ids("just: a mapping\n", lambda r: "x" + r) == ("just: a mapping\n", 0, True)
    assert rewrite_ids("- a\n- b\n", lambda r: "x" + r)[2] is True
    assert rewrite_ids("rules: [unclosed", lambda r: "x" + r) == ("rules: [unclosed", 0, False)


def test_rewrite_survives_non_ascii_content():
    text = "rules:\n  - id: r\n    message: 'zażółć gęślą jaźń ✓'\n    pattern: x\n"
    new, n, ok = rewrite_ids(text, lambda rid: "pkg." + rid)
    assert ok and n == 1 and "zażółć gęślą jaźń ✓" in new and "id: pkg.r" in new


# ------------------------------------------------------------------ stage_rules


def _write(path: Path, text: str) -> Path:
    """Write `text` to `path`, creating its directories; returns `path`."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


def _ids(root: Path) -> list[str]:
    """The id of every rule in every rules file under `root`, in file order."""
    out = []
    for f in sorted(root.rglob("*.y*ml")):
        out += [r["id"] for r in yaml.safe_load(f.read_text())["rules"]]
    return out


def test_staging_gives_colliding_ids_distinct_registry_style_ids(tmp_path):
    src = tmp_path / "pack" / "yaml"
    _write(src / "kubernetes" / "security" / "dup.yaml", RULES.replace("first-rule", "dup"))
    _write(src / "docker-compose" / "security" / "dup.yaml", RULES.replace("first-rule", "dup"))
    [staged] = stage_rules([src], tmp_path / "state", key="k")
    ids = _ids(staged)
    assert "yaml.kubernetes.security.dup" in ids and "yaml.docker-compose.security.dup" in ids
    assert len(ids) == len(set(ids))


def test_staging_makes_ids_unique_even_when_a_file_repeats_one(tmp_path):
    src = tmp_path / "pack" / "csharp"
    twice = RULES.replace("first-rule", "ssrf").replace("quoted-rule", "ssrf")
    _write(src / "lang" / "ssrf.yaml", twice)
    [staged] = stage_rules([src], tmp_path / "state", key="k")
    assert sorted(_ids(staged)) == ["csharp.lang.ssrf", "csharp.lang.ssrf-2"]


def test_staging_skips_test_fixtures_and_non_yaml_files(tmp_path):
    src = tmp_path / "pack" / "python"
    _write(src / "a" / "rule.yaml", RULES)
    _write(src / "a" / "rule.test.yaml", "not: a rule file\n")
    _write(src / "a" / "rule.py", "print('fixture')\n")
    [staged] = stage_rules([src], tmp_path / "state", key="k")
    assert sorted(p.name for p in staged.rglob("*") if p.is_file()) == [".staged", "rule.yaml"]


def test_staging_is_reused_until_the_key_changes(tmp_path):
    src = tmp_path / "pack" / "python"
    _write(src / "a" / "rule.yaml", RULES)
    state = tmp_path / "state"
    [first] = stage_rules([src], state, key="k1")
    marker = first / ".staged"
    stamp = marker.stat().st_mtime_ns
    [again] = stage_rules([src], state, key="k1")
    assert again == first and marker.stat().st_mtime_ns == stamp  # nothing rewritten
    [other] = stage_rules([src], state, key="k2")
    assert other != first


def test_a_sources_ids_do_not_depend_on_which_other_sources_are_staged(tmp_path):
    root = tmp_path / "pack"
    _write(root / "go" / "a" / "r.yaml", RULES)
    _write(root / "java" / "a" / "r.yaml", RULES)
    alone = _ids(stage_rules([root / "go"], tmp_path / "s1", key="k")[0])
    together = _ids(stage_rules([root / "java", root / "go"], tmp_path / "s2", key="k")[1])
    assert alone == together


def test_a_single_rule_file_can_be_staged(tmp_path):
    f = _write(tmp_path / "custom.yaml", RULES)
    [staged] = stage_rules([f], tmp_path / "state", key="k")
    assert _ids(staged) == ["first-rule", "quoted-rule"]


@pytest.mark.opengrep
def test_rules_that_collide_by_plain_id_both_fire_once_staged(tmp_path):
    """opengrep's --experimental engine does not rewrite ids, so two rules with the same plain
    id silently overwrite each other (seen in opengrep-rules: kubernetes vs docker-compose
    seccomp-confinement-disabled). Staging must keep both."""
    pack = tmp_path / "pack" / "rules"
    for name, call in (("a", "foo"), ("b", "bar")):
        _write(pack / name / "dup.yaml", f"rules:\n  - id: dup\n    languages: [python]\n    message: m\n    severity: WARNING\n    pattern: {call}(...)\n")
    target = tmp_path / "target"
    _write(target / "x.py", "foo(1)\n")
    _write(target / "y.py", "bar(2)\n")
    staged = stage_rules([pack], tmp_path / "state", key="k")
    found = sorted((f.path, f.rule_id) for f in parse_results(run_opengrep(target, staged)))
    assert found == [("x.py", "rules.a.dup"), ("y.py", "rules.b.dup")]


# --------------------------------------------------------------- selecting dirs


def test_select_rule_dirs_returns_only_existing_known_directories_in_stable_order(tmp_path):
    for name in ("python", "go", "scripts", "stats"):
        (tmp_path / name).mkdir()
    picked = select_rule_dirs(tmp_path, {"python", "go", "scripts", "java", "generic"})
    assert [p.name for p in picked] == ["go", "python"]  # scripts is tooling, java/generic do not exist


# -------------------------------------------------------------------- git sync


def _make_remote(tmp_path: Path) -> tuple[Path, str]:
    """A local git repository holding `RULES` as ``python/r.yaml``; returns it and its commit."""
    repo = tmp_path / "remote"
    repo.mkdir()
    env = {"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@t", "PATH": "/usr/bin:/bin"}
    run = lambda *a: subprocess.run(["git", *a], cwd=repo, check=True, capture_output=True, text=True, env=env).stdout.strip()  # noqa: E731
    run("init", "-q")
    (repo / "python").mkdir()
    (repo / "python" / "r.yaml").write_text(RULES)
    run("add", ".")
    run("commit", "-qm", "rules")
    return repo, run("rev-parse", "HEAD")


@pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")
def test_sync_fetches_the_pinned_commit_and_is_idempotent(tmp_path):
    remote, sha = _make_remote(tmp_path)
    messages: list[str] = []
    dest = tmp_path / "state" / "opengrep-rules"
    assert sync_rules(dest, url=remote.as_uri(), commit=sha, log=messages.append) == dest
    assert checkout_head(dest) == sha and (dest / "python" / "r.yaml").exists()
    assert any("Commons Clause" in m for m in messages)  # the licence notice is shown
    messages.clear()
    sync_rules(dest, url=remote.as_uri(), commit=sha, log=messages.append)
    assert messages == []  # already at the commit: nothing fetched, nothing logged


@pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")
def test_sync_refuses_to_overwrite_a_directory_that_is_not_a_checkout(tmp_path):
    remote, sha = _make_remote(tmp_path)
    dest = tmp_path / "precious"
    _write(dest / "notes.txt", "do not delete")
    with pytest.raises(RulesError, match="not a git checkout"):
        sync_rules(dest, url=remote.as_uri(), commit=sha)
    assert (dest / "notes.txt").read_text() == "do not delete"


@pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")
def test_sync_reports_an_unknown_commit(tmp_path):
    remote, _ = _make_remote(tmp_path)
    with pytest.raises(RulesError):
        sync_rules(tmp_path / "d", url=remote.as_uri(), commit="0" * 40)
