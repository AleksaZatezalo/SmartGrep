"""Guards for the benchmark that ships in benchmarks/starter.

A label is a pair of line numbers, so editing a fixture (or bumping the pinned rules) can quietly
leave a label pointing at the wrong code, which would show up as a score change that means
nothing. These tests fail instead: every label must point at a real file and line, every
vulnerability must still be reported by the analyzer (but for the one documented blind spot),
and nothing the analyzer reports may be left unlabelled.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from smartgrep.bench import EvalConfig, load_benchmark, make_scanner, run_benchmark
from smartgrep.bench.report import ambiguous, coverage_gaps, unlabelled
from smartgrep.pipeline import ScanSettings

from conftest import pack_state

STARTER = Path(__file__).parent.parent / "benchmarks" / "starter"
CUSTOM_RULE_CASES = ["py-cmdi", "py-stitch", "py-guards", "py-long"]  # they carry their own rules: no pack needed
FIXTURE_CASES = {"py-cmdi", "py-stitch"}  # these two reuse the unit-test fixtures in tests/fixtures
PACK_CASES = ["js-express", "java-servlet", "go-http", "php-site"]  # scanned with the pinned opengrep-rules


def analyzer_run(case_ids: list[str], state: Path):
    """Scan the given starter cases with opengrep and score the analyzer alone (no model is called)."""
    benchmark = load_benchmark(STARTER).select(case_ids)
    scanner = make_scanner(state=state, base=ScanSettings())
    results = run_benchmark(benchmark, [EvalConfig()], scanner=scanner, llm_factory=None, dry_run=True)
    return results.runs[0]


def test_every_label_points_at_an_existing_file_and_line():
    benchmark = load_benchmark(STARTER)  # checks regions against the files
    assert [c.id for c in benchmark.cases] == CUSTOM_RULE_CASES + PACK_CASES
    for case in benchmark.cases:
        assert case.vulnerabilities and case.decoys, f"{case.id} needs both kinds of label to say anything about triage"
        assert case.language, case.id


def test_the_long_handlers_are_longer_than_the_default_whole_function_limit():
    # py-long exists to exercise the context options: each handler must be too long to be shown whole by default
    import ast

    from smartgrep.context import ContextOptions

    tree = ast.parse((STARTER / "py-long" / "code" / "orders.py").read_text())
    handlers = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.decorator_list]
    assert len(handlers) == 5
    for fn in handlers:
        assert fn.end_lineno - fn.lineno + 1 >= ContextOptions().whole_function_lines + 10, fn.name


def test_the_benchmark_does_not_say_which_site_is_which_in_the_code_the_model_reads():
    # Labels live in case.json, never in the sources: a prompt would carry them to the model.
    benchmark = load_benchmark(STARTER)
    words = {"vulnerable", "decoy", "false positive", "true positive", "safe variant"}
    for case in benchmark.cases:
        for path in case.root.rglob("*"):
            if path.is_file() and path.suffix in {".py", ".js", ".java", ".go", ".php"}:
                text = path.read_text(encoding="utf-8", errors="replace").lower()
                leaked = {w for w in words if w in text}
                # the fixtures' docstrings ("deliberately vulnerable") and the pycmdi comment aimed at reviewers are deliberate
                assert not leaked or case.id in FIXTURE_CASES, (case.id, path.name, leaked)


@pytest.mark.opengrep
def test_the_custom_rule_cases_are_labelled_completely(tmp_path):
    run = analyzer_run(CUSTOM_RULE_CASES, tmp_path)
    never, prefiltered = coverage_gaps(run)
    assert never == [("py-cmdi", "across-files")]  # a taint-only rule cannot see across files; documented in the case
    assert {c.case_id: len(c.records) for c in run.cases}["py-guards"] == 18
    assert {c.case_id: len(c.records) for c in run.cases}["py-long"] == 5
    assert prefiltered == []
    assert [(c, r.summary) for c, r in unlabelled(run)] == []
    assert ambiguous(run) == []


@pytest.mark.pack
def test_the_cases_that_use_the_real_rule_pack_are_labelled_completely(tmp_path):
    state = tmp_path / "state"
    state.mkdir()
    os.symlink(pack_state() / "rules", state / "rules")  # reuse the checkout, keep caches out of it
    run = analyzer_run(PACK_CASES, state)
    never, prefiltered = coverage_gaps(run)
    assert never == [] and prefiltered == []
    assert [(c, r.summary, r.rules) for c, r in unlabelled(run)] == []
    assert ambiguous(run) == []
    # both command-injection joins in the JavaScript case are made: the real one and the one into a validating helper
    stitched = {label for c in run.cases for r in c.records if r.stitched for label in (r.vulnerabilities or r.decoys)}
    assert stitched == {"cmdi-ping", "cmdi-lookup"}
