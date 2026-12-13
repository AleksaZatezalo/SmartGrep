"""Tests for `smartgrep.bench.runner` and the ``eval`` command: running a sweep against saved scans,
the plan and the call limit, repeats, the scan cache, and the command line around it.

Offline: the scanner returns the saved scans of the ``stitch`` fixture and the model is a `FakeLLM`.
The one test marked ``opengrep`` runs the shipped stitch case with the real binary.
"""

from __future__ import annotations

import copy
import json
from dataclasses import replace
from pathlib import Path

import pytest

from smartgrep import cli
from smartgrep.bench import EvalConfig, expand_grid, load_benchmark, make_scanner, run_benchmark
from smartgrep.bench import runner
from smartgrep.bench.runner import describe_rules
from smartgrep.bench.metrics import verdict_flips
from smartgrep.bench.report import comparison_rows, lost_real, render_markdown
from smartgrep.bench.results import EvalResults
from smartgrep.llm import CachedLLM
from smartgrep.pipeline import PipelineError, RuleSet, Scanned, ScanSettings

from conftest import (
    DEFAULT_REPLY, SAVED_STITCH_BRIDGE, SAVED_STITCH_SCAN, STITCH, FakeLLM, edge_reply,
)

STARTER = Path(__file__).parent.parent / "benchmarks" / "starter"  # the benchmark that ships with the repository

# What a careful reviewer would say about the stitch fixture's five sites.
SCRIPT = {
    "isalnum": {"verdict": "false_positive", "explanation": "the callee validates", "neutralized_at_step": 3, "edges": [edge_reply(preserved="no")]},
    "views_collision": {"verdict": "false_positive", "explanation": "resolves to other.run_ping", "neutralized_at_step": 1, "edges": [edge_reply(resolves="no")]},
    "handler_real": {"verdict": "true_positive", "explanation": "reaches the shell", "edges": [edge_reply()]},
}


def write_case(tmp_path: Path) -> Path:
    """Write a ``case.json`` that labels the ``stitch`` fixture; returns the file.

    One vulnerability (``ping``, which the stitched join and the callee's own pattern finding both
    match) and two decoys, which are what `SCRIPT` expects a careful reviewer to dismiss.
    """
    d = tmp_path / "bench"
    d.mkdir(exist_ok=True)
    (d / "case.json").write_text(json.dumps({
        "id": "stitch",
        "root": str(STITCH),
        "scope": {"cwe": ["CWE-78"]},
        "vulnerabilities": [{"id": "ping", "match": [
            {"source": "views.py:7", "sink": "helpers.py:6"}, {"site": "pattern", "sink": "helpers.py:6"}]}],
        "decoys": [
            {"id": "validated", "why": "x", "match": [
                {"source": "views.py:12", "sink": "helpers.py:12"}, {"site": "pattern", "sink": "helpers.py:12"}]},
            {"id": "other-function", "why": "x", "match": [{"source": "views_collision.py:7", "sink": "helpers.py:6"}]},
        ],
    }))
    return d / "case.json"


def saved_scanner(calls: list | None = None):
    """A scanner for `run_benchmark` that returns the saved scans of the ``stitch`` fixture instead of
    running opengrep. The bridge scan is included only when stitching is wanted; `calls`, if given,
    collects ``(case id, need_stitch)`` for each request."""
    raw = json.loads(SAVED_STITCH_SCAN.read_text())
    bridge = json.loads(SAVED_STITCH_BRIDGE.read_text())

    def scanner(case, need_stitch):
        if calls is not None:
            calls.append((case.id, need_stitch))
        return Scanned(
            raw=copy.deepcopy(raw), bridge=copy.deepcopy(bridge) if need_stitch else None,
            stitch_info={"bridge_rules": 0}, opengrep="test", rules_meta={"description": "saved scan"},
        )

    return scanner


@pytest.fixture
def benchmark(tmp_path):
    """The benchmark loaded from `write_case`."""
    return load_benchmark(write_case(tmp_path))


def run(benchmark, configs=None, *, llm=None, factory=None, **kw):
    """Run `benchmark` with the saved scanner and one `llm` (or a `factory` of them); other keywords
    go to `run_benchmark`."""
    return run_benchmark(
        benchmark, configs or [EvalConfig()], scanner=kw.pop("scanner", saved_scanner()),
        llm_factory=factory or ((lambda config, salt: llm) if llm else None), **kw,
    )


# ------------------------------------------------------------------------ scoring


def test_triage_is_scored_against_the_analyzer_on_the_same_sites(benchmark):
    results = run(benchmark, llm=FakeLLM(SCRIPT))
    [analyzer, after] = comparison_rows(results, "not_dismissed")
    # opengrep alone reports 5 sites: 2 real (the stitched join and the callee's own flag) and 3 look-alikes
    assert (analyzer["sites"], analyzer["real"], analyzer["decoy+unlabelled"], analyzer["AvgFDR"]) == ("5", "2", "3+0", "60.0%")
    # the model keeps both real ones and dismisses all three look-alikes
    assert (after["sites"], after["real"], after["decoy+unlabelled"], after["AvgFDR"]) == ("2", "2", "0+0", "0.0%")
    assert (after["real kept"], after["false removed"], after["AvgF1"], after["detected"]) == ("2/2", "3/3", "1.00", "1/1")


def test_a_model_that_dismisses_everything_loses_the_vulnerability(benchmark):
    dismiss = {**DEFAULT_REPLY, "verdict": "false_positive", "explanation": "no"}
    results = run(benchmark, llm=FakeLLM(default=dismiss))
    after = comparison_rows(results, "not_dismissed")[1]
    assert (after["sites"], after["detected"], after["real kept"], after["false removed"], after["AvgF1"]) == ("0", "0/1", "0/2", "3/3", "0.00")
    assert len(lost_real(results.runs[0])) == 2
    assert "Real sites dismissed (2)" in render_markdown(results)


def test_a_dry_run_scores_only_the_analyzer_and_calls_no_model(benchmark):
    results = run(benchmark, dry_run=True)
    assert results.dry_run and comparison_rows(results, "analyzer")[0]["sites"] == "5"
    assert {r.status for r in results.runs[0].records()} == {"not_triaged"}
    assert not any(results.runs[0].usage().values())  # nothing was spent


def test_each_site_is_judged_once_and_the_cost_follows_the_answers(benchmark):
    llm = FakeLLM(SCRIPT)
    results = run(benchmark, llm=llm)
    assert len(llm.calls) == 5
    run0 = results.runs[0]
    assert run0.usage()["calls"] == 5 and run0.recorded()["input_tokens"] == 500
    # five answers of 100 tokens in and 20 out, at the configured model's list price
    assert run0.cost() == pytest.approx((500 * 2 + 100 * 10) / 1e6)


def test_a_model_without_a_known_price_has_no_cost_estimate(benchmark):
    results = run(benchmark, [EvalConfig(model="home-grown-model")], llm=FakeLLM(SCRIPT))
    assert results.runs[0].cost() is None
    assert comparison_rows(results, "not_dismissed")[1]["est. cost"] == "-"
    assert "cost unknown for this model" in render_markdown(results)


def test_cached_answers_still_report_what_they_cost(benchmark, tmp_path):
    inner = FakeLLM(SCRIPT)
    factory = lambda config, salt: CachedLLM(inner, tmp_path / "cache", salt=salt)  # noqa: E731
    first = run(benchmark, factory=factory)
    second = run(benchmark, factory=factory)
    assert len(inner.calls) == 5  # the second run asked nothing
    assert (second.runs[0].usage()["calls"], second.runs[0].usage()["cache_hits"]) == (0, 5)
    assert second.runs[0].recorded() == first.runs[0].recorded()  # what the answers cost does not vanish on a replay
    assert [r.verdict for r in second.runs[0].records()] == [r.verdict for r in first.runs[0].records()]


# ------------------------------------------------------------------ the sweep


def test_every_configuration_is_run_and_gets_its_own_model_client(benchmark):
    asked = []

    def factory(config, salt):
        asked.append((config.effort, config.context_lines, salt))
        return FakeLLM(SCRIPT)

    grid = expand_grid(efforts=["low", "high"], context_lines=[3, 9])
    results = run(benchmark, grid, factory=factory)
    assert [c.name for c in results.configs()] == [c.name for c in grid]
    assert {(e, c) for e, c, _ in asked} == {("low", 3), ("low", 9), ("high", 3), ("high", 9)}
    assert len(results.runs) == 4 and all(r.repeat == 0 for r in results.runs)


def test_a_smaller_context_window_changes_the_prompts_but_not_the_sites(benchmark):
    seen = {}

    def factory(config, salt):
        seen[config.context_lines] = FakeLLM(SCRIPT)
        return seen[config.context_lines]

    run(benchmark, expand_grid(context_lines=[0, 12], whole_function_lines=[0]), factory=factory)
    sizes = {ctx: sum(len(u) for _, u in llm.calls) for ctx, llm in seen.items()}
    assert len(seen[0].calls) == len(seen[12].calls) == 5 and sizes[0] < sizes[12]


def test_stitching_can_be_compared_on_and_off(benchmark):
    results = run(benchmark, expand_grid(stitch=[True, False]), llm=FakeLLM(SCRIPT))
    rows = comparison_rows(results, "not_dismissed")
    assert [r["configuration"] for r in rows[:2]] == ["analyzer alone (with stitching)", "analyzer alone (without stitching)"]
    assert (rows[0]["sites"], rows[1]["sites"]) == ("5", "2")  # without the join only the two pattern flags remain
    # without stitching, the real vulnerability is still found, but only through the callee's own flag
    assert (rows[1]["detected"], rows[1]["real"], rows[1]["decoy+unlabelled"]) == ("1/1", "1", "1+0")


def test_a_scan_is_made_once_per_case_however_many_configurations_run(benchmark):
    calls = []
    run(benchmark, expand_grid(efforts=["low", "medium", "high"]), llm=FakeLLM(SCRIPT), scanner=saved_scanner(calls))
    assert calls == [("stitch", True)]
    calls.clear()
    run(benchmark, expand_grid(stitch=[False]), dry_run=True, scanner=saved_scanner(calls))
    assert calls == [("stitch", False)]  # nobody asked for stitching, so no bridge scan is made


# ----------------------------------------------------------------------- repeats


def test_repeats_sample_the_model_afresh_and_the_noise_is_counted(benchmark, tmp_path):
    clients = {}

    def factory(config, salt):  # the first repeat believes everything, the second dismisses everything
        reply = {**DEFAULT_REPLY, "verdict": "false_positive" if salt == "rep1" else "true_positive"}
        clients.setdefault(salt, FakeLLM(default=reply))
        return CachedLLM(clients[salt], tmp_path / "cache", salt=salt)

    results = run(benchmark, factory=factory, repeats=2)
    assert results.repeats == 2 and [r.repeat for r in results.runs] == [0, 1]
    assert set(clients) == {"rep0", "rep1"} and len(clients["rep0"].calls) == len(clients["rep1"].calls) == 5
    assert verdict_flips([r.records() for r in results.runs]) == 5
    text = render_markdown(results)
    assert "## Noise" in text and "| 5/5 |" in text
    again = run(benchmark, factory=factory, repeats=2)  # replaying a repeated run reproduces it from the cache
    assert [len(c.calls) for c in clients.values()] == [5, 5]
    assert verdict_flips([r.records() for r in again.runs]) == 5


def test_a_single_run_uses_the_unsalted_cache_that_scan_shares(benchmark):
    salts = []
    run(benchmark, factory=lambda config, salt: salts.append(salt) or FakeLLM(SCRIPT))
    assert set(salts) == {""}


# ------------------------------------------------------------------ the call limit


def test_a_sweep_that_needs_too_many_new_calls_does_not_start(benchmark, tmp_path):
    inner = FakeLLM(SCRIPT)
    factory = lambda config, salt: CachedLLM(inner, tmp_path / "cache", salt=salt)  # noqa: E731
    with pytest.raises(PipelineError, match="needs up to 5 new LLM calls \\(limit 4\\)"):
        run(benchmark, factory=factory, max_calls=4)
    assert inner.calls == []  # nothing was spent before refusing
    with pytest.raises(PipelineError, match="needs up to 10 new LLM calls"):
        run(benchmark, expand_grid(efforts=["low", "high"]), factory=lambda c, s: CachedLLM(FakeLLM(SCRIPT), tmp_path / "other", salt=s), max_calls=9)
    run(benchmark, factory=factory, max_calls=5)
    assert len(inner.calls) == 5


def test_answers_already_cached_do_not_count_against_the_limit(benchmark, tmp_path):
    inner = FakeLLM(SCRIPT)
    factory = lambda config, salt: CachedLLM(inner, tmp_path / "cache", salt=salt)  # noqa: E731
    run(benchmark, factory=factory, max_calls=5)
    run(benchmark, factory=factory, max_calls=0)  # all five are cached, so this costs nothing
    assert len(inner.calls) == 5


def test_a_dry_run_ignores_the_limit(benchmark):
    run(benchmark, dry_run=True, max_calls=0)


def test_the_run_needs_a_configuration_and_a_model(benchmark):
    with pytest.raises(PipelineError, match="no configurations"):
        run_benchmark(benchmark, [], scanner=saved_scanner(), llm_factory=None, dry_run=True)
    with pytest.raises(PipelineError, match="LLM factory is required"):
        run_benchmark(benchmark, [EvalConfig()], scanner=saved_scanner(), llm_factory=None)


def test_a_fatal_model_error_stops_the_run_with_the_reason(benchmark):
    from smartgrep.llm import FatalLLMError

    with pytest.raises(PipelineError, match="triage aborted on case stitch: AuthenticationError"):
        run(benchmark, llm=FakeLLM({"": FatalLLMError("AuthenticationError: bad key")}))


def test_a_site_that_fails_is_counted_as_not_dismissed_and_reported(benchmark):
    from smartgrep.llm import LLMError

    llm = FakeLLM({**SCRIPT, "views_collision": LLMError("refused")})
    results = run(benchmark, llm=llm)
    assert results.runs[0].errors() == 1
    assert "1 site(s) failed to be judged" in render_markdown(results)
    assert comparison_rows(results, "not_dismissed")[1]["decoy+unlabelled"] == "1+0"  # the failed one still counts


# ------------------------------------------------------------------- scan cache


@pytest.fixture
def counting_scan(monkeypatch):
    """Replace the scan, the rule lookup and the version lookup in `runner` with fakes, so that no
    opengrep is needed. The returned list collects the `ScanSettings` of every scan that actually
    runs; a cache hit adds nothing."""
    calls = []

    def fake_scan(target, rules, settings, *, out_dir, binary=None, log=None):
        calls.append(settings)
        return Scanned(raw={"results": [], "paths": {"scanned": ["a"]}}, bridge={"results": []} if settings.stitch else None,
                       stitch_info={"enabled": settings.stitch}, opengrep="1.0", rules_meta={"description": "d", "dirs": ["python"]})

    monkeypatch.setattr(runner, "scan", fake_scan)
    monkeypatch.setattr(runner, "resolve_rules", lambda **kw: RuleSet([], [], {"description": "d", "dirs": ["python"]}, "key1"))
    monkeypatch.setattr(runner, "opengrep_version", lambda binary: "1.0")
    return calls


def test_a_scan_is_cached_until_the_code_changes(benchmark, tmp_path, counting_scan):
    case = benchmark.cases[0]
    scanner = make_scanner(state=tmp_path / "state")
    scanner(case, True)
    scanner(case, True)
    assert len(counting_scan) == 1
    make_scanner(state=tmp_path / "state", refresh=True)(case, True)
    assert len(counting_scan) == 2  # --rescan
    changed = replace(case, root=tmp_path / "copy")
    (tmp_path / "copy").mkdir()
    (tmp_path / "copy" / "x.py").write_text("print(1)\n")
    make_scanner(state=tmp_path / "state")(changed, True)
    assert len(counting_scan) == 3  # a different tree is a different scan


def test_a_scan_without_stitching_does_not_stand_in_for_one_with_it(benchmark, tmp_path, counting_scan):
    case = benchmark.cases[0]
    scanner = make_scanner(state=tmp_path / "state")
    scanner(case, False)
    scanner(case, True)
    assert [s.stitch for s in counting_scan] == [False, True]
    scanner(case, False)  # the stitched scan has everything the plain one has
    assert len(counting_scan) == 2


def test_the_rules_line_names_each_custom_rule_set_and_the_pack_once():
    pack = lambda dirs: {"source": "opengrep-rules", "commit": "f1d2b562b414783763fd02a6ed2736eaed622efa", "dirs": dirs}  # noqa: E731
    metas = [{"source": "custom", "description": "custom: rule.yaml"}, pack(["ai", "java"]), {"source": "custom", "description": "custom: rule.yaml"}, pack(["ai", "go"])]
    assert describe_rules(metas) == "custom: rule.yaml; opengrep-rules @ f1d2b562 (ai, java, go)"
    assert describe_rules([]) == "" and describe_rules([{"source": "saved", "description": "saved scan x"}]) == "saved scan x"


def test_a_scan_error_says_which_case_failed(benchmark, tmp_path, monkeypatch):
    from smartgrep.scanner import ScanError

    monkeypatch.setattr(runner, "resolve_rules", lambda **kw: (_ for _ in ()).throw(PipelineError("no matching rule directories found")))
    with pytest.raises(PipelineError, match="^case stitch: no matching rule directories found"):
        make_scanner(state=tmp_path / "state")(benchmark.cases[0], True)
    monkeypatch.setattr(runner, "resolve_rules", lambda **kw: RuleSet([], [], {"description": "d", "dirs": []}, "k"))
    monkeypatch.setattr(runner, "opengrep_version", lambda binary: "1.0")
    monkeypatch.setattr(runner, "scan", lambda *a, **k: (_ for _ in ()).throw(ScanError("opengrep scanned 0 files")))
    with pytest.raises(ScanError, match="^case stitch: opengrep scanned 0 files"):
        make_scanner(state=tmp_path / "state")(benchmark.cases[0], True)


def test_the_report_says_when_sites_were_dismissed_by_propagation(benchmark):
    llm = FakeLLM(SCRIPT)
    results = run(benchmark, llm=llm)
    assert "dismissed by propagation" not in render_markdown(results)
    results.runs[0].cases[0].records[0].origin = "propagated"
    text = render_markdown(results)
    assert "dismissed by propagation" in text and "sonnet-5-5/medium/ctx5/fn40/stitch: 1." in text


def test_the_scan_depends_on_the_scope_and_the_files_selected(benchmark, tmp_path, counting_scan):
    case = benchmark.cases[0]
    base = ScanSettings()
    scanner = lambda **kw: make_scanner(state=tmp_path / "state", **kw)  # noqa: E731
    scanner(base=base)(case, True)
    scanner(base=replace(base, min_severity="ERROR"))(case, True)
    scanner(base=base)(replace(case, scope_cwes=("CWE-89",)), True)
    scanner(base=base)(replace(case, excludes=("vendor/",)), True)
    assert len(counting_scan) == 4
    assert counting_scan[2].cwes == frozenset({"CWE-89"}) and counting_scan[3].excludes == ("vendor/",)


# ------------------------------------------------------------------------- CLI


@pytest.fixture
def fake_cli(monkeypatch):
    """Make the ``eval`` command use the saved scans and a scripted model instead of opengrep and the
    API. A dummy API key is set so that the key check passes; nothing reaches the network."""
    llm = FakeLLM(SCRIPT)
    monkeypatch.setattr(cli, "AnthropicLLM", lambda *a, **k: llm)
    monkeypatch.setattr(cli, "make_scanner", lambda **kw: saved_scanner())
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-key")
    return llm


def evaluate(tmp_path, *extra, case=None):
    """Run ``smartgrep eval`` on `case` (by default `write_case`'s) with the `extra` options; returns
    the exit status and the output directory."""
    case = case or write_case(tmp_path)
    out = tmp_path / "out"
    return cli.main(["eval", str(case), "--out", str(out), "--state-dir", str(tmp_path / "state"), "-q", *extra]), out


def test_eval_writes_results_and_a_report_and_prints_the_comparison(tmp_path, fake_cli, capsys):
    code, out = evaluate(tmp_path)
    assert code == 0 and sorted(p.name for p in out.iterdir()) == ["report.md", "results.json"]
    shown = capsys.readouterr().out
    assert "Benchmark stitch: 1 case(s)" in shown and "analyzer alone (with stitching)" in shown
    assert "after triage: everything not dismissed" in shown and "5 answers (0 replayed from the cache)" in shown
    results = EvalResults.from_dict(json.loads((out / "results.json").read_text()))
    assert len(results.runs) == 1 and len(results.runs[0].records()) == 5
    assert "# Evaluation: stitch" in (out / "report.md").read_text()


def test_running_the_same_evaluation_again_is_answered_from_the_cache_and_changes_nothing(tmp_path, fake_cli, capsys):
    evaluate(tmp_path)
    first = json.loads((tmp_path / "out" / "results.json").read_text())
    capsys.readouterr()
    code, _ = evaluate(tmp_path)
    assert code == 0 and len(fake_cli.calls) == 5
    assert "5 answers (5 replayed from the cache)" in capsys.readouterr().out
    second = json.loads((tmp_path / "out" / "results.json").read_text())
    assert second["runs"][0]["cases"][0]["recorded"] == first["runs"][0]["cases"][0]["recorded"]


def test_refresh_asks_the_model_again(tmp_path, fake_cli):
    evaluate(tmp_path)
    evaluate(tmp_path, "--refresh")
    assert len(fake_cli.calls) == 10


def test_a_sweep_runs_every_combination(tmp_path, fake_cli):
    code, out = evaluate(tmp_path, "--effort", "low", "--effort", "high", "--stitch", "both")
    assert code == 0
    results = EvalResults.from_dict(json.loads((out / "results.json").read_text()))
    assert [(c.effort, c.stitch) for c in results.configs()] == [("low", True), ("low", False), ("high", True), ("high", False)]


def test_repeats_come_out_as_separate_runs(tmp_path, fake_cli):
    code, out = evaluate(tmp_path, "--repeats", "3")
    results = EvalResults.from_dict(json.loads((out / "results.json").read_text()))
    assert code == 0 and [r.repeat for r in results.runs] == [0, 1, 2] and results.repeats == 3
    assert len(fake_cli.calls) == 15  # each repeat sampled afresh


def test_a_dry_run_needs_no_api_key_and_calls_nothing(tmp_path, monkeypatch, capsys):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.delenv("ANTHROPIC_AUTH_TOKEN", raising=False)
    monkeypatch.setattr(cli, "make_scanner", lambda **kw: saved_scanner())
    code, out = evaluate(tmp_path, "--dry-run")
    assert code == 0 and "analyzer alone (no LLM)" in capsys.readouterr().out
    assert EvalResults.from_dict(json.loads((out / "results.json").read_text())).dry_run


def test_the_call_limit_is_enforced_from_the_command_line(tmp_path, fake_cli, capsys):
    code, _ = evaluate(tmp_path, "--max-calls", "2")
    assert code == 2 and "needs up to 5 new LLM calls (limit 2)" in capsys.readouterr().err and fake_cli.calls == []


def test_show_rerenders_the_report_from_saved_results(tmp_path, fake_cli, capsys):
    _, out = evaluate(tmp_path)
    (out / "report.md").unlink()
    capsys.readouterr()
    assert cli.main(["eval", "--show", str(out / "results.json")]) == 0
    assert "# Evaluation: stitch" in (out / "report.md").read_text()
    assert "after triage: confirmed only" in capsys.readouterr().out
    assert len(fake_cli.calls) == 5  # showing results asks nothing new


@pytest.mark.parametrize(
    "argv, message",
    [
        (["eval"], "give a benchmark to run, or --show"),
        (["eval", "x", "--show", "y"], "give a benchmark to run, or --show"),
        (["eval", "--show", "/nonexistent/results.json"], "cannot read results"),
        (["eval", "/nonexistent/benchmark"], "benchmark not found"),
    ],
)
def test_eval_reports_bad_usage_without_a_traceback(argv, message, capsys):
    assert cli.main(argv) == 2
    assert message in capsys.readouterr().err


def test_eval_rejects_an_unknown_case_zero_repeats_and_a_missing_key(tmp_path, monkeypatch, capsys):
    case = write_case(tmp_path)
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.delenv("ANTHROPIC_AUTH_TOKEN", raising=False)
    base = ["eval", str(case), "--state-dir", str(tmp_path / "s"), "--out", str(tmp_path / "o")]
    assert cli.main([*base, "--case", "nope"]) == 2 and "no such case: nope" in capsys.readouterr().err
    assert cli.main([*base, "--repeats", "0"]) == 2 and "--repeats must be at least 1" in capsys.readouterr().err
    assert cli.main(base) == 2 and "ANTHROPIC_API_KEY is not set" in capsys.readouterr().err


def test_a_failed_site_makes_the_exit_code_nonzero_but_the_results_are_written(tmp_path, monkeypatch, capsys):
    from smartgrep.llm import LLMError

    llm = FakeLLM({**SCRIPT, "views_collision": LLMError("refused")})
    monkeypatch.setattr(cli, "AnthropicLLM", lambda *a, **k: llm)
    monkeypatch.setattr(cli, "make_scanner", lambda **kw: saved_scanner())
    monkeypatch.setenv("ANTHROPIC_API_KEY", "k")
    code, out = evaluate(tmp_path)
    assert code == 1 and (out / "results.json").exists()
    assert "could not be judged" in capsys.readouterr().err


@pytest.mark.opengrep
def test_eval_runs_the_shipped_stitch_case_with_real_opengrep(tmp_path, monkeypatch, capsys):
    llm = FakeLLM(SCRIPT)
    monkeypatch.setattr(cli, "AnthropicLLM", lambda *a, **k: llm)
    monkeypatch.setenv("ANTHROPIC_API_KEY", "k")
    code, out = evaluate(tmp_path, case=STARTER / "py-stitch" / "case.json")
    assert code == 0
    results = EvalResults.from_dict(json.loads((out / "results.json").read_text()))
    analyzer, after = comparison_rows(results, "not_dismissed")
    assert (analyzer["sites"], analyzer["real"], analyzer["decoy+unlabelled"]) == ("5", "2", "3+0")
    assert (after["sites"], after["real kept"], after["false removed"]) == ("2", "2/2", "3/3")
