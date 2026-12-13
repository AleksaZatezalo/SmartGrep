"""Tests for `smartgrep.bench.metrics`, `results` and `report`: IRIS's metrics under each policy, the
counts of what triage did, repeats, cost, storage, and the rendered tables.
"""

from __future__ import annotations

import json

import pytest

from smartgrep.bench.metrics import (
    POLICIES, SiteRecord, add_confusions, aggregate, case_metrics, confusion, is_reported, summarize, verdict_flips,
)
from smartgrep.bench.report import (
    by_kind_rows, comparison_rows, coverage_gaps, lost_real, render_console, render_markdown, spend, surviving_false,
)
from smartgrep.bench.results import CaseRun, EvalConfig, EvalResults, Run, expand_grid
from smartgrep.llm import Usage, estimate_cost


def rec(id, outcome, verdict=None, *, status="triaged", vulns=(), decoys=(), kind="path", stitched=False):
    """A `SiteRecord` with the fields the tests care about set and the others filled in."""
    return SiteRecord(
        id=id, kind=kind, stitched=stitched, path="a.py", line=1, cwe="CWE-78", severity="ERROR", status=status,
        verdict=verdict, confidence="high" if verdict else None, explanation="why", origin="llm" if verdict else None,
        neutralized_at_step=0, edges=[], vulnerabilities=list(vulns), decoys=list(decoys), outcome=outcome,
        ambiguous=False, rules=["r"], summary=f"a.py:{id}",
    )


# One case, worked out by hand. Real vulnerabilities v1..v3.
RECORDS = [
    rec("a", "tp", "true_positive", vulns=["v1"]),
    rec("b", "tp", "false_positive", vulns=["v2"]),  # a real site the model wrongly dismissed
    rec("c", "decoy", "false_positive", decoys=["d1"]),  # a decoy it rightly dismissed
    rec("d", "decoy", "uncertain", decoys=["d2"]),
    rec("e", "unlabelled", "true_positive"),
    rec("f", "tp", None, status="prefiltered", vulns=["v3"]),  # removed by the path heuristics in every arm
]
VULNS = ["v1", "v2", "v3"]


# --------------------------------------------------------------------------- policies


def test_each_policy_decides_which_sites_count_as_reported():
    shown = {p: [r.id for r in RECORDS if is_reported(r, p)] for p in POLICIES}
    assert shown == {
        "analyzer": ["a", "b", "c", "d", "e"],  # the prefiltered site is gone in every arm
        "not_dismissed": ["a", "d", "e"],  # only a false_positive verdict removes a site
        "confirmed": ["a", "e"],  # only true_positive stays
    }


def test_a_site_the_model_never_judged_counts_as_not_dismissed():
    unjudged = rec("g", "tp", None, status="error", vulns=["v1"])
    assert is_reported(unjudged, "not_dismissed") and not is_reported(unjudged, "confirmed")


def test_an_unknown_policy_is_an_error():
    with pytest.raises(ValueError, match="unknown policy"):
        is_reported(RECORDS[0], "everything")


# ---------------------------------------------------------------------------- per case


def test_case_metrics_for_the_analyzer_alone():
    m = case_metrics(VULNS, RECORDS, "analyzer")
    assert (m.reported, m.tp_sites, m.decoy_sites, m.unlabelled_sites) == (5, 2, 2, 1)
    assert (m.vulns_hit, m.vulns_total, m.detected) == (2, 3, True)  # v3 only appeared in a prefiltered site
    assert m.precision == pytest.approx(0.4)
    assert m.f1 == pytest.approx(2 * 0.4 * 1 / 1.4)  # recall is 1 for a detected case


def test_case_metrics_after_triage_keeping_everything_not_dismissed():
    m = case_metrics(VULNS, RECORDS, "not_dismissed")
    assert (m.reported, m.tp_sites, m.decoy_sites, m.unlabelled_sites, m.vulns_hit) == (3, 1, 1, 1, 1)
    assert m.precision == pytest.approx(1 / 3) and m.f1 == pytest.approx(0.5)


def test_case_metrics_after_triage_keeping_only_confirmed_sites():
    m = case_metrics(VULNS, RECORDS, "confirmed")
    assert (m.reported, m.tp_sites, m.unlabelled_sites, m.vulns_hit) == (2, 1, 1, 1)
    assert m.precision == pytest.approx(0.5) and m.f1 == pytest.approx(2 * 0.5 / 1.5)


def test_a_case_that_reports_nothing_has_no_precision_and_an_f1_of_zero():
    m = case_metrics(VULNS, [], "analyzer")
    assert (m.reported, m.precision, m.f1, m.detected) == (0, None, 0.0, False)


def test_a_case_that_reports_only_false_sites_is_not_detected_and_scores_zero():
    m = case_metrics(VULNS, [rec("x", "decoy", "true_positive")], "analyzer")
    assert (m.detected, m.precision, m.f1) == (False, 0.0, 0.0)


# -------------------------------------------------------------------------- aggregate


def test_aggregates_follow_iris_definitions():
    # case 1: 4 reported, 3 real -> FDR .25; case 2: 2 reported, none real; case 3: reports nothing
    c1 = case_metrics(["v"], [rec(str(i), "tp" if i < 3 else "decoy", "true_positive", vulns=["v"] if i < 3 else []) for i in range(4)], "analyzer")
    c2 = case_metrics(["v"], [rec("x", "decoy", "true_positive"), rec("y", "unlabelled", "true_positive")], "analyzer")
    c3 = case_metrics(["v"], [], "analyzer")
    a = aggregate([c1, c2, c3])
    assert a.cases == 3 and a.detected == 1
    assert a.avg_fdr == pytest.approx((0.25 + 1.0) / 2)  # only the cases that reported something
    assert a.avg_f1 == pytest.approx((2 * 0.75 / 1.75) / 3)  # a case with no report counts as 0
    assert (a.reported, a.tp_sites, a.fp_sites) == (6, 3, 3)
    assert a.precision == pytest.approx(0.5) and a.vuln_recall == pytest.approx(1 / 3)


def test_aggregate_of_nothing_is_defined():
    a = aggregate([])
    assert (a.cases, a.detected, a.avg_fdr, a.avg_f1, a.precision, a.vuln_recall) == (0, 0, None, 0.0, None, None)


# ---------------------------------------------------------------------------- triage


def test_confusion_counts_what_triage_did_to_real_and_false_sites():
    kept = confusion(RECORDS, "not_dismissed")
    assert (kept.true_sites, kept.kept_true, kept.lost_true) == (2, 1, 1)  # a kept, b dismissed
    assert (kept.false_sites, kept.removed_false, kept.kept_false) == (3, 1, 2)  # c dismissed; d and e kept
    assert (kept.true_kept_rate, kept.false_removed_rate) == (0.5, pytest.approx(1 / 3))
    strict = confusion(RECORDS, "confirmed")
    assert (strict.kept_true, strict.removed_false) == (1, 2)  # "uncertain" no longer survives


def test_confusion_with_no_sites_has_no_rates_and_adds_up():
    empty = confusion([], "confirmed")
    assert (empty.true_kept_rate, empty.false_removed_rate) == (None, None)
    total = add_confusions([confusion(RECORDS, "confirmed"), confusion(RECORDS, "confirmed")])
    assert (total.true_sites, total.kept_true, total.false_sites, total.removed_false) == (4, 2, 6, 4)


def test_verdict_flips_count_sites_whose_verdict_differs_between_repeats():
    run1 = [rec("a", "tp", "true_positive"), rec("b", "decoy", "false_positive"), rec("p", "tp", None, status="prefiltered")]
    run2 = [rec("a", "tp", "false_positive"), rec("b", "decoy", "false_positive"), rec("p", "tp", None, status="prefiltered")]
    assert verdict_flips([run1, run2]) == 1
    assert verdict_flips([run1, run1]) == 0
    assert verdict_flips([run1]) == 0


def test_summarize_gives_mean_and_range():
    s = summarize([2, 4, 9])
    assert (s.mean, s.low, s.high, s.spread) == (5, 2, 9, 7)


# ---------------------------------------------------------------------- price estimates


def test_costs_are_estimated_from_list_prices_with_thinking_counted_as_output():
    usage = {"input_tokens": 1_000_000, "output_tokens": 500_000, "cache_read_tokens": 2_000_000, "cache_write_tokens": 100_000}
    assert estimate_cost("claude-sonnet-5-5", usage) == pytest.approx(2.0 + 5.0 + 0.2 + 0.25)
    assert estimate_cost("claude-haiku-5-5", {"input_tokens": 1_000_000, "output_tokens": 1_000_000}) == pytest.approx(0.6)
    assert estimate_cost("claude-opus-5-5", Usage(input_tokens=1_000_000, output_tokens=1_000_000)) == pytest.approx(24.0)


def test_a_dated_snapshot_has_the_price_of_its_alias_and_an_unknown_model_has_none():
    assert estimate_cost("claude-sonnet-5-5-20261101", {"input_tokens": 1_000_000}) == pytest.approx(2.0)
    assert estimate_cost("claude-sonnet-5-50", {"input_tokens": 1}) is None  # not a snapshot of sonnet-5-5
    assert estimate_cost("some-other-model", {"input_tokens": 1}) is None


# ----------------------------------------------------------------------- grid and results


def test_the_grid_is_every_combination_with_the_first_option_varying_slowest():
    grid = expand_grid(models=["m1", "m2"], efforts=["low", "high"], context_lines=[3], stitch=[True, False])
    assert len(grid) == 8
    assert [(c.model, c.effort, c.stitch) for c in grid[:3]] == [("m1", "low", True), ("m1", "low", False), ("m1", "high", True)]
    assert len({c.name for c in grid}) == 8  # every configuration has its own name


def test_a_configuration_is_named_by_everything_that_distinguishes_it():
    assert EvalConfig("claude-sonnet-5-5", "low", 8, 0, False).name == "sonnet-5-5/low/ctx8/fn0/nostitch"


def make_results(*, dry_run=False, repeats=1, verdicts=("true_positive",)) -> EvalResults:
    """Two cases scored under one configuration; `verdicts` has one entry per repeat for site `a`."""
    config = EvalConfig(model="claude-sonnet-5-5")
    cases = [{"id": "c1", "vulnerabilities": 3, "decoys": 2, "description": ""}, {"id": "c2", "vulnerabilities": 1, "decoys": 0, "description": ""}]
    runs = []
    for rep in range(repeats):
        c1 = [r for r in RECORDS]
        c1[0] = rec("a", "tp", verdicts[rep % len(verdicts)], vulns=["v1"])
        c2 = [rec("z", "tp", "true_positive", vulns=["w1"], kind="path", stitched=True)]
        usage = {"calls": 6, "cache_hits": 0, "input_tokens": 6000, "output_tokens": 3000}
        runs.append(Run(config, rep, [
            CaseRun("c1", VULNS, c1, usage=usage, recorded=usage, planned_calls=5),
            CaseRun("c2", ["w1"], c2, usage={"calls": 1, "input_tokens": 1000, "output_tokens": 500}, recorded={"calls": 1, "input_tokens": 1000, "output_tokens": 500}),
        ]))
    return EvalResults("bm", "about", cases, runs, dry_run=dry_run, repeats=repeats, meta={"opengrep": "1.2", "rules": "pack"})


def test_results_survive_a_round_trip_through_json():
    results = make_results(repeats=2, verdicts=("true_positive", "false_positive"))
    back = EvalResults.from_dict(json.loads(json.dumps(results.to_dict())))
    assert back.to_dict() == results.to_dict()
    assert render_markdown(back) == render_markdown(results)


def test_results_from_another_schema_version_are_refused():
    data = make_results().to_dict()
    data["schema_version"] = 99
    with pytest.raises(ValueError, match="unsupported results schema 99"):
        EvalResults.from_dict(data)


def test_run_totals_add_up_across_cases():
    run = make_results().runs[0]
    assert run.recorded() == {"calls": 7, "cache_hits": 0, "input_tokens": 7000, "output_tokens": 3500}
    assert run.cost() == pytest.approx(7000 * 2 / 1e6 + 3500 * 10 / 1e6)
    assert run.errors() == 0


# --------------------------------------------------------------------------- the report


def test_the_comparison_table_puts_the_analyzer_next_to_each_policy():
    results = make_results()
    base, after = comparison_rows(results, "not_dismissed")
    assert base["configuration"] == "analyzer alone (with stitching)"
    assert (base["detected"], base["sites"], base["real"], base["decoy+unlabelled"], base["vulns found"]) == ("2/2", "6", "3", "2+1", "3/4")
    assert after["configuration"].startswith("sonnet-5-5/medium")
    assert (after["sites"], after["real"], after["decoy+unlabelled"]) == ("4", "2", "1+1")
    assert after["real kept"] == "2/3" and after["false removed"] == "1/3"
    assert after["calls (cached)"] == "7 (0)" and after["tokens in/out"] == "7,000/3,500" and after["est. cost"] == "$0.049"


def test_a_dry_run_shows_only_the_analyzer():
    rows = comparison_rows(make_results(dry_run=True), "analyzer")
    assert [r["configuration"] for r in rows] == ["analyzer alone (with stitching)"]
    text = render_markdown(make_results(dry_run=True))
    assert "**Dry run**" in text and "What triage got wrong" not in text and "## Analyzer baseline" in text


def test_repeats_are_reported_as_a_mean_with_the_range_and_their_noise_is_measured():
    results = make_results(repeats=2, verdicts=("true_positive", "false_positive"))
    [_, row] = comparison_rows(results, "not_dismissed")
    assert row["sites"] == "3.5 (3..4)" and row["real"] == "1.5 (1..2)"
    text = render_markdown(results)
    assert "## Noise" in text and "| 1/" in text  # site `a` flipped between the two repeats


def markdown_tables(text: str):
    """(the line before, the rows) for each markdown table in `text`."""
    lines, i = text.splitlines(), 0
    while i < len(lines):
        if not lines[i].startswith("|"):
            i += 1
            continue
        j = i
        while j < len(lines) and lines[j].startswith("|"):
            j += 1
        yield (lines[i - 1] if i else ""), lines[i:j]
        i = j


def test_the_markdown_report_has_every_section_and_well_formed_tables():
    text = render_markdown(make_results())
    for heading in ("# Evaluation: bm", "## After triage: everything not dismissed", "## After triage: confirmed only", "## Per case",
                    "## By kind of site", "## Ground truth and analyzer coverage", "## What triage got wrong"):
        assert heading in text, heading
    assert "## Noise" not in text  # one repeat: nothing to compare
    tables = list(markdown_tables(text))
    assert len(tables) >= 4
    for before, rows in tables:
        assert before == "", f"a table must follow a blank line, not {before!r}"
        assert set(rows[1].replace("|", "")) == {"-"}, "the second row is the separator"
        assert len({row.count("|") for row in rows}) == 1, f"rows of unequal width in {rows[0]}"


def test_the_report_names_the_real_sites_triage_dismissed_and_the_false_ones_it_kept():
    run = make_results().runs[0]
    assert [(c, r.id) for c, r in lost_real(run)] == [("c1", "b")]
    assert [(c, r.id) for c, r in surviving_false(run)] == [("c1", "d"), ("c1", "e")]
    text = render_markdown(make_results())
    assert "Real sites dismissed (1)" in text and "False sites kept (2)" in text


def test_coverage_gaps_separate_what_the_analyzer_missed_from_what_the_prefilter_removed():
    never, filtered = coverage_gaps(make_results().runs[0])
    assert filtered == [("c1", "v3")]  # v3 only appears in a site the path heuristics removed
    assert never == []  # w1 is matched by a reported site in c2
    results = make_results()
    results.runs[0].cases[1].vulnerabilities = ["w1", "w2"]
    never, _ = coverage_gaps(results.runs[0])
    assert never == [("c2", "w2")]
    assert "`c2`:w2" in render_markdown(results)


def test_triage_is_broken_down_by_the_kind_of_site():
    rows = by_kind_rows(make_results())
    kinds = {r[1]: r[2:] for r in rows}
    assert kinds["path"] == ["1/2", "1/3"] and kinds["stitched path"] == ["1/1", "-"]


def test_the_console_table_is_a_subset_of_the_report():
    out = render_console(make_results())
    assert "analyzer alone (with stitching)" in out and "after triage: confirmed only" in out
    assert "tokens in/out" not in out and "real kept" in out


def test_the_spend_summary_reports_answers_replays_and_cost():
    answers, replayed, dollars = spend(make_results())
    assert (answers, replayed) == (7, 0) and dollars == pytest.approx(0.049)
