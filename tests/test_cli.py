"""Tests for ``smartgrep scan`` (`smartgrep.cli`): dry runs, a full run with a scripted model, the
cache, the filters, exit codes and error messages.

Offline: scans come from the saved opengrep output and the model is a `FakeLLM`. The tests marked
``opengrep`` run the whole pipeline with the real binary.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from smartgrep import cli
from smartgrep.llm import FatalLLMError, LLMError

from conftest import (
    PYCMDI, SAVED_STITCH_BRIDGE, SAVED_STITCH_SCAN, STITCH, FakeLLM, edge_reply,
)

SCRIPT = {
    # the three stitched paths of the stitch fixtures, as a careful reviewer would judge them
    "handler_real": {"verdict": "true_positive", "explanation": "reaches the shell via import helpers", "edges": [edge_reply()]},
    "handler_guarded": {"verdict": "false_positive", "explanation": "the callee validates", "neutralized_at_step": 3, "edges": [edge_reply(preserved="no")]},
    "views_collision": {"verdict": "false_positive", "explanation": "resolves to other.run_ping", "neutralized_at_step": 1, "edges": [edge_reply(resolves="no")]},
}


def scan(tmp_path: Path, *extra: str, target: Path = STITCH, saved=SAVED_STITCH_SCAN, bridge=SAVED_STITCH_BRIDGE):
    """Run ``smartgrep scan`` on `target` from saved scans, writing to ``tmp_path/out``; returns the
    exit status. Passing None for `saved` or `bridge` leaves that option out."""
    args = ["scan", str(target), "--out", str(tmp_path / "out"), "--state-dir", str(tmp_path / "state"), "-q"]
    if saved is not None:
        args += ["--opengrep-json", str(saved)]
    if bridge is not None:
        args += ["--opengrep-bridge-json", str(bridge)]
    return cli.main([*args, *extra])


def findings(tmp_path: Path) -> dict:
    """The findings.json that `scan` wrote."""
    return json.loads((tmp_path / "out" / "findings.json").read_text())


@pytest.fixture
def fake(monkeypatch):
    """Replace the Anthropic client with a scripted `FakeLLM`. A dummy API key is set so that the
    key check passes; nothing reaches the network."""
    llm = FakeLLM(SCRIPT)
    monkeypatch.setattr(cli, "AnthropicLLM", lambda *a, **k: llm)
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-key")
    return llm


# ------------------------------------------------------------------- dry run


def test_dry_run_from_saved_scans_stitches_and_writes_everything(tmp_path, capsys):
    assert scan(tmp_path, "--dry-run") == 0
    out = tmp_path / "out"
    assert sorted(p.name for p in out.iterdir()) == ["findings.json", "opengrep.json", "report.md", "results.sarif", "triage"]
    data = findings(tmp_path)
    assert len(data["sites"]) == 5 and data["meta"]["stitched"]["total"] == 3
    assert data["meta"]["stitching"] == {"enabled": True, "callees": 2, "bridge_rules": 0, "bridge_flows": 3, "bridge_errors": 0, "stitched_paths": 3}
    assert data["meta"]["dry_run"] is True and data["meta"]["model"] is None
    assert len(list((out / "triage").glob("*.json"))) == 5
    shown = capsys.readouterr().out
    assert "5 sites (3 taint paths, 3 stitched across files)" in shown and "Dry run: about" in shown and "input tokens in all" in shown


def test_without_a_saved_bridge_scan_there_is_no_stitching_offline(tmp_path):
    assert scan(tmp_path, "--dry-run", bridge=None) == 0
    data = findings(tmp_path)
    assert data["meta"]["stitching"] == {"enabled": False}
    assert [s["kind"] for s in data["sites"]] == ["pattern", "pattern"]


def test_no_stitch_turns_it_off_even_when_a_bridge_scan_is_given(tmp_path):
    assert scan(tmp_path, "--dry-run", "--no-stitch") == 0
    assert findings(tmp_path)["meta"]["stitching"] == {"enabled": False}


def test_dry_run_needs_no_api_key(tmp_path, monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.delenv("ANTHROPIC_AUTH_TOKEN", raising=False)
    assert scan(tmp_path, "--dry-run") == 0


# ------------------------------------------------------------------- triage


def test_full_run_with_a_scripted_model_judges_each_stitched_join(tmp_path, fake, capsys):
    assert scan(tmp_path) == 0
    data = findings(tmp_path)
    by_caller = {}
    for s in data["sites"]:
        if s["stitched"]:
            caller = next(x["path"] for x in s["steps"] if x["kind"] == "call")
            callee = next(x["line"] for x in s["steps"] if x["kind"] == "sink")
            by_caller[(caller, callee)] = s["assessment"]
    assert by_caller[("views.py", 6)]["verdict"] == "true_positive"  # handler_real
    guarded = by_caller[("views.py", 12)]
    assert guarded["verdict"] == "false_positive" and guarded["edges"][0]["taint_preserved"] == "no"
    collision = by_caller[("views_collision.py", 6)]
    assert collision["verdict"] == "false_positive" and collision["edges"][0]["resolves_to_callee"] == "no"
    assert data["meta"]["usage"]["calls"] == 5 and data["meta"]["model"] == "claude-sonnet-5-5"
    assert "LLM calls 5" in capsys.readouterr().out


def test_a_second_identical_run_is_served_entirely_from_the_cache(tmp_path, fake, capsys):
    scan(tmp_path)
    calls = len(fake.calls)
    capsys.readouterr()
    assert scan(tmp_path) == 0
    assert len(fake.calls) == calls  # nothing new was asked
    assert "cache hits 5" in capsys.readouterr().out
    assert (tmp_path / "state" / "cache" / "llm").is_dir()


def test_refresh_asks_again(tmp_path, fake):
    scan(tmp_path)
    calls = len(fake.calls)
    scan(tmp_path, "--refresh")
    assert len(fake.calls) == 2 * calls


def test_max_sites_limits_the_spend_and_marks_the_rest(tmp_path, fake):
    assert scan(tmp_path, "--max-sites", "2") == 0
    data = findings(tmp_path)
    assert len(fake.calls) == 2
    assert sum(1 for s in data["sites"] if s["status"] == "not_triaged") == 3


def test_min_severity_and_category_filters_apply(tmp_path, fake):
    assert scan(tmp_path, "--dry-run", "--min-severity", "ERROR") == 0
    data = findings(tmp_path)
    assert data["meta"]["dropped"] == {"severity": 2}  # the two WARNING audit findings
    assert scan(tmp_path, "--dry-run", "--category", "performance") == 0
    assert findings(tmp_path)["meta"]["dropped"]["category"] >= 1


def test_the_cwe_option_keeps_only_findings_for_that_weakness(tmp_path, capsys):
    assert scan(tmp_path, "--dry-run", "--cwe", "78") == 0  # every finding of the stitch fixture is CWE-78
    assert len(findings(tmp_path)["sites"]) == 5 and findings(tmp_path)["meta"]["dropped"] == {}
    assert scan(tmp_path, "--dry-run", "--cwe", "CWE-89", "--cwe", "cwe-22") == 0
    data = findings(tmp_path)
    assert data["sites"] == [] and data["meta"]["dropped"] == {"cwe": 2}  # the scan's two findings
    assert data["meta"]["stitching"]["stitched_paths"] == 0  # out-of-scope findings are not stitched either


def test_a_malformed_cwe_is_a_usage_error_not_a_traceback(tmp_path, capsys):
    assert scan(tmp_path, "--dry-run", "--cwe", "injection") == 2
    assert "not a CWE id: 'injection'" in capsys.readouterr().err


def test_a_failing_request_makes_the_exit_code_nonzero_but_the_report_is_written(tmp_path, monkeypatch, capsys):
    llm = FakeLLM({**SCRIPT, "views_collision": LLMError("model refused")})
    monkeypatch.setattr(cli, "AnthropicLLM", lambda *a, **k: llm)
    monkeypatch.setenv("ANTHROPIC_API_KEY", "k")
    assert scan(tmp_path) == 1
    data = findings(tmp_path)
    assert sum(1 for s in data["sites"] if s["status"] == "error") == 1
    assert (tmp_path / "out" / "report.md").exists()


def test_a_fatal_error_aborts_with_a_clear_message(tmp_path, monkeypatch, capsys):
    llm = FakeLLM({"": FatalLLMError("AuthenticationError: invalid x-api-key")})
    monkeypatch.setattr(cli, "AnthropicLLM", lambda *a, **k: llm)
    monkeypatch.setenv("ANTHROPIC_API_KEY", "bad")
    assert scan(tmp_path, "--concurrency", "1") == 1
    assert "Triage aborted: AuthenticationError: invalid x-api-key" in capsys.readouterr().err


# -------------------------------------------------------------- user errors


def test_a_missing_api_key_is_a_clear_error_not_a_traceback(tmp_path, monkeypatch, capsys):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.delenv("ANTHROPIC_AUTH_TOKEN", raising=False)
    assert scan(tmp_path) == 2
    assert "ANTHROPIC_API_KEY is not set" in capsys.readouterr().err


def test_a_missing_target_is_a_clear_error(tmp_path, capsys):
    assert cli.main(["scan", str(tmp_path / "nope"), "--out", str(tmp_path / "o")]) == 2
    assert "target not found" in capsys.readouterr().err


def test_a_missing_rules_directory_is_a_clear_error(tmp_path, capsys):
    assert cli.main(["scan", str(PYCMDI), "--rules-dir", str(tmp_path / "nope"), "--out", str(tmp_path / "o"), "--state-dir", str(tmp_path / "s")]) == 2
    assert "rules directory not found" in capsys.readouterr().err


def test_unknown_options_are_rejected_by_the_parser():
    with pytest.raises(SystemExit) as exc:
        cli.main(["scan", ".", "--lang", "cobol"])
    assert exc.value.code == 2
    with pytest.raises(SystemExit) as exc:
        cli.main(["--version"])
    assert exc.value.code == 0


# ---------------------------------------------------------- real opengrep


@pytest.mark.opengrep
def test_full_pipeline_with_real_opengrep_stitches_and_dry_runs(tmp_path, capsys):
    rc = cli.main(["scan", str(STITCH), "--rules-dir", str(STITCH), "--dry-run", "-q",
                   "--out", str(tmp_path / "out"), "--state-dir", str(tmp_path / "state")])
    assert rc == 0
    data = findings(tmp_path)
    assert data["meta"]["stitching"]["stitched_paths"] == 3 and len(data["sites"]) == 5
    assert (tmp_path / "out" / "bridge-rules.yaml").exists() and (tmp_path / "out" / "opengrep-bridge.json").exists()


@pytest.mark.opengrep
def test_scanning_nothing_is_an_error_not_a_clean_result(tmp_path, capsys):
    """Zero files scanned looks identical to "no findings"; for a security tool that must fail loudly."""
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "a.py").write_text("import os\nos.system('x')\n")
    rc = cli.main(["scan", str(proj), "--rules-dir", str(STITCH), "--exclude", "*.py", "--dry-run", "-q",
                   "--out", str(tmp_path / "o"), "--state-dir", str(tmp_path / "s")])
    assert rc == 2 and "scanned 0 files although" in capsys.readouterr().err


@pytest.mark.opengrep
def test_a_scan_root_under_a_default_ignored_directory_is_still_scanned(tmp_path, capsys):
    """Regression: with --experimental opengrep scanned nothing when the scan root sat under tests/
    inside a git repository. The project root is pinned, so the root itself is never ignored."""
    import shutil
    import subprocess

    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    dest = tmp_path / "tests" / "svc"
    shutil.copytree(STITCH, dest)
    rc = cli.main(["scan", str(dest), "--rules-dir", str(dest), "--dry-run", "-q",
                   "--out", str(tmp_path / "o"), "--state-dir", str(tmp_path / "s")])
    assert rc == 0
    assert json.loads((tmp_path / "o" / "findings.json").read_text())["meta"]["stitching"]["stitched_paths"] == 3
