"""Tests for `smartgrep.scanner`: flattening opengrep's taint trace, parsing its JSON into findings,
and building the command line.

Most tests parse hand-made JSON or the saved scans of the fixtures. The ones marked ``opengrep``
run the real binary.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from smartgrep.scanner import (
    build_command, extract_cwes, git_ignored_patterns, linearize_trace, normalize_path,
    normalize_rule_id, parse_results, run_opengrep, scanned_file_count,
)

from conftest import PYCMDI


def loc(line: int, path: str = "a.py") -> dict:
    """An opengrep location object covering columns 1 to 9 of one line."""
    return {"path": path, "start": {"line": line, "col": 1, "offset": 0}, "end": {"line": line, "col": 9, "offset": 8}}


def var(line: int, name: str, path: str = "a.py") -> dict:
    """An intermediate-variable entry of a taint trace."""
    return {"location": loc(line, path), "content": name}


def kinds(steps) -> list[tuple[str, int]]:
    """``(kind, line)`` of each step: the shape of a trace, for comparing."""
    return [(s.kind, s.span.line) for s in steps]


# ----------------------------------------------------------------- trace linearization


def test_trace_direct_flow():
    trace = {
        "taint_source": ["CliLoc", [loc(5), "request.args.get('h')"]],
        "intermediate_vars": [var(5, "host")],
        "taint_sink": ["CliLoc", [loc(7), "os.system(cmd)"]],
    }
    assert kinds(linearize_trace(trace)) == [("source", 5), ("var", 5), ("sink", 7)]


def test_trace_sink_reached_through_a_call_puts_the_call_first():
    # Real shape from opengrep: Source(24) -> host(24) -> build_cmd(25) -> name(8) -> cmd(25)
    # -> call run(26) -> cmd(12) -> sink(13). SARIF reports the same order.
    trace = {
        "taint_source": ["CliLoc", [loc(24), "request.args.get('host')"]],
        "intermediate_vars": [var(24, "host"), var(25, "build_cmd"), var(8, "name"), var(25, "cmd")],
        "taint_sink": ["CliCall", [[loc(26), "run"], [var(12, "cmd")], ["CliLoc", [loc(13), "subprocess.run(cmd)"]]]],
    }
    assert kinds(linearize_trace(trace)) == [
        ("source", 24), ("var", 24), ("var", 25), ("var", 8), ("var", 25),
        ("call", 26), ("var", 12), ("sink", 13),
    ]


def test_trace_source_reached_through_a_call_puts_the_real_source_first():
    trace = {
        "taint_source": ["CliCall", [[loc(10), "get_host"], [], ["CliLoc", [loc(6), "request.args.get('host')"]]]],
        "intermediate_vars": [var(10, "h")],
        "taint_sink": ["CliLoc", [loc(11), "subprocess.run(h)"]],
    }
    steps = linearize_trace(trace)
    assert kinds(steps) == [("source", 6), ("call", 10), ("var", 10), ("sink", 11)]
    assert steps[0].text == "request.args.get('host')"


@pytest.mark.parametrize(
    "trace",
    [None, {}, {"taint_source": ["CliLoc", [loc(1), "x"]]}, {"taint_source": ["Weird", []], "taint_sink": ["CliLoc", [loc(1), "x"]]}],
)
def test_trace_malformed_or_missing_yields_no_steps(trace):
    assert linearize_trace(trace) == ()


# ------------------------------------------------------------------------ id and cwe


def test_cwe_extraction_handles_long_names_lists_and_duplicates():
    assert extract_cwes("CWE-78: Improper Neutralization of Special Elements") == ("CWE-78",)
    assert extract_cwes(["CWE-79: XSS", "CWE-79: again", "cwe-022"]) == ("CWE-79", "CWE-22")
    assert extract_cwes(None) == ()
    assert extract_cwes("no cwe here") == ()


def test_rule_id_prefix_is_stripped_from_scans_made_by_the_default_engine():
    # Saved scans from the default engine carry opengrep's dotted-path prefix.
    prefix = "home.u.proj..smartgrep.rules.opengrep-rules."
    raw = prefix + "python.flask.security.injection.os-system"
    assert normalize_rule_id(raw, [prefix]) == "python.flask.security.injection.os-system"
    assert normalize_rule_id("plain-id", [prefix]) == "plain-id"


def test_normalize_path():
    assert normalize_path("./src/a.py") == "src/a.py"
    assert normalize_path("src/a.py") == "src/a.py"


# -------------------------------------------------------------- parsing a real scan


def test_parse_saved_scan_of_the_fixtures(saved_scan):
    findings = parse_results(saved_scan)
    by_loc = {(f.path, f.span.line): f for f in findings}
    assert sorted(by_loc) == [
        ("app.py", 15), ("app.py", 21), ("app.py", 36),
        ("injection.py", 10), ("prop.py", 10), ("srccall.py", 12),
    ]
    direct = by_loc[("app.py", 21)]
    assert direct.cwe == ("CWE-78",)
    assert direct.category == "security" and direct.confidence == "HIGH"
    assert direct.severity == "ERROR"
    assert [(s.kind, s.span.line) for s in direct.trace] == [("source", 20), ("var", 20), ("sink", 21)]
    assert [(s.kind, s.name) for s in direct.scopes] == [("function", "direct")]
    # cross-function flow: the sink is in run(), reached via a call from indirect()
    cross = by_loc[("app.py", 15)]
    assert ("call", 28) in [(s.kind, s.span.line) for s in cross.trace]
    # source behind a call
    srccall = by_loc[("srccall.py", 12)]
    assert [(s.kind, s.span.line) for s in srccall.trace][:2] == [("source", 7), ("call", 11)]


def test_the_constant_and_cross_file_cases_are_not_flagged(saved_scan):
    flagged = {(f.path, f.span.line) for f in parse_results(saved_scan)}
    assert not any(p == "app.py" and line >= 40 for p, line in flagged)  # constant()
    assert not any(p.startswith("xfile") for p, _ in flagged)


# ----------------------------------------------------------------------- command


def test_command_pins_project_root_and_excludes_our_own_dirs():
    cmd = build_command("opengrep", [Path("/r/python")], ".", project_root=Path("/work/app"), excludes=["/build/"])
    assert cmd[cmd.index("--project-root") + 1] == "/work/app"
    assert "--experimental" in cmd and "--output-enclosing-context" in cmd and "--taint-intrafile" in cmd
    assert cmd.count("--exclude") == 3 and "smartgrep-out" in cmd and "/build/" in cmd
    assert cmd[-1] == "."
    assert "--taint-intrafile" not in build_command("o", [], ".", project_root=Path("/x"), taint_intrafile=False)


# ------------------------------------------------------------------- git ignore


@pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")
def test_git_ignored_patterns_collapse_directories_and_are_anchored(tmp_path):
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    (tmp_path / ".gitignore").write_text("build_out/\nsecret\\[1\\].py\n")
    (tmp_path / "build_out").mkdir()
    (tmp_path / "build_out" / "x.py").write_text("x = 1\n")
    (tmp_path / "secret[1].py").write_text("x = 1\n")
    (tmp_path / "keep.py").write_text("x = 1\n")
    patterns = git_ignored_patterns(tmp_path)
    assert "/build_out/" in patterns
    assert "/secret\\[1\\].py" in patterns  # glob characters escaped
    assert all(p.startswith("/") for p in patterns)


def test_git_ignored_patterns_outside_a_work_tree_is_empty(tmp_path):
    assert git_ignored_patterns(tmp_path) == []


# ------------------------------------------------------ real opengrep (integration)


@pytest.mark.opengrep
def test_real_scan_of_the_fixtures_matches_the_saved_scan(saved_scan):
    raw = run_opengrep(PYCMDI, [PYCMDI / "rule.yaml"])
    live = {(f.path, f.span.line) for f in parse_results(raw)}
    saved = {(f.path, f.span.line) for f in parse_results(saved_scan)}
    assert live == saved
    assert scanned_file_count(raw) == 6


@pytest.mark.opengrep
def test_scan_path_containing_tests_dir_inside_a_git_repo_is_not_silently_skipped(tmp_path):
    """Regression: with --experimental, opengrep scanned 0 files when the scan root sat under
    tests/ inside a git repo. We pin --project-root to avoid it."""
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    dest = tmp_path / "tests" / "svc"
    shutil.copytree(PYCMDI, dest)
    raw = run_opengrep(dest, [dest / "rule.yaml"])
    assert scanned_file_count(raw) == 6
    assert len(parse_results(raw)) == 6


@pytest.mark.opengrep
def test_scan_honors_gitignore_even_though_project_root_is_pinned(tmp_path):
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    code = 'import os\nfrom flask import request\n\n\ndef f():\n    return os.system("x " + request.args.get("h"))\n'
    (tmp_path / "app.py").write_text(code)
    (tmp_path / "gen").mkdir()
    (tmp_path / "gen" / "out.py").write_text(code)
    (tmp_path / ".gitignore").write_text("gen/\n")
    raw = run_opengrep(tmp_path, [PYCMDI / "rule.yaml"])
    assert sorted(raw["paths"]["scanned"]) == ["app.py"]


@pytest.mark.opengrep
def test_cross_file_taint_is_a_known_blind_spot():
    """Documents a limit of opengrep's OSS engine: taint does not cross files. If this starts
    failing, opengrep gained cross-file analysis and the README should say so."""
    xfile = PYCMDI / "xfile"
    raw = run_opengrep(xfile, [PYCMDI / "rule.yaml"])
    assert scanned_file_count(raw) == 2
    assert parse_results(raw) == []


def test_bridge_findings_keep_the_metavariable_bindings_and_rule_metadata(stitch_bridge):
    findings = parse_results(stitch_bridge)
    assert len(findings) == 3
    by_name = {f.bindings["$SGF"][0] for f in findings}
    assert by_name == {"run_ping", "run_ping_safe"}
    f = next(f for f in findings if f.path == "views.py" and f.bindings["$SGF"][0] == "run_ping")
    text, span = f.bindings["$SGF"]
    assert (span.path, span.line) == ("views.py", 8)
    assert f.bindings["$SGARG"][0] == "host"
    assert f.metadata["smartgrep_origin"] == "fixture-cmd-injection"
    assert [(sc.kind, sc.name, sc.path) for sc in f.scopes] == [("function", "handler_real", "views.py")]


def test_scopes_are_tagged_with_the_file_they_belong_to(saved_scan):
    f = next(f for f in parse_results(saved_scan) if f.span.line == 15)
    assert all(sc.path == "app.py" for sc in f.scopes)
