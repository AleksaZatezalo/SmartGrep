"""Tests for `smartgrep.report`: bucketing, findings.json, the markdown report, and SARIF (validated
against the official schema).
"""

from __future__ import annotations

import json

import jsonschema
import pytest

from smartgrep.models import Assessment, EdgeAssessment
from smartgrep.report import SCHEMA_VERSION, bucket, build_json, build_sarif, counts, render_markdown, stitched_counts, write_reports

from conftest import SARIF_SCHEMA, make_finding, make_path_finding, make_site, make_stitched_finding


def triaged(site, verdict, *, confidence="high", why="because of line 3", step=0, edges=(), origin="llm"):
    """Mark `site` as triaged with an `Assessment` built from the arguments; returns the site."""
    site.status = "triaged"
    site.assessment = Assessment(verdict, confidence, why, neutralized_at_step=step, edges=list(edges), origin=origin, model="m")
    return site


@pytest.fixture
def sites():
    """One site of every kind a report must handle: a likely-real and a dismissed stitched path, a
    dismissed plain path (propagated), one that needs review, and one each that was skipped by the
    prefilter, failed, and was not triaged."""
    real_stitched = triaged(
        make_site(make_stitched_finding(rule="stitched:python.flask.os-system")), "true_positive", why="host reaches the shell (step 1 to 4)",
        edges=[EdgeAssessment(1, "yes", "yes", "yes", "import helpers resolves it")],
    )
    dismissed_stitched = triaged(
        make_site(make_stitched_finding(caller="views_collision.py", sink_line=12, uid="s2", rule="stitched:python.flask.os-system")),
        "false_positive", why="the import points at module other | not helpers", step=1,
        edges=[EdgeAssessment(1, "no", "yes", "unsure", "from other import run_ping")],
    )
    dismissed_plain = triaged(make_site(make_path_finding(sink=("a.py", 9), rule="taint")), "false_positive", why="guard at line 7", step=2, origin="propagated")
    review = triaged(make_site(make_finding(path="c.py", line=4, rule="audit", severity="WARNING")), "uncertain", confidence="low", why="depends on the caller")
    skipped = make_site(make_finding(path="tests/test_x.py", line=1, rule="skipme"))
    skipped.status, skipped.reason = "prefiltered", "test path (tests/)"
    broken = make_site(make_finding(path="d.py", line=2, rule="broken"))
    broken.status, broken.reason = "error", "model refused"
    todo = make_site(make_finding(path="e.py", line=2, rule="todo"))
    todo.status, todo.reason = "not_triaged", "dry run"
    return [real_stitched, dismissed_stitched, dismissed_plain, review, skipped, broken, todo]


# The run metadata that `build_json` and `render_markdown` read.
META = {"target": "/work/app", "model": "claude-x", "effort": "medium", "opengrep": "1.26.0",
        "rules": {"description": "opengrep-rules @ f1d2b562 (python)"}, "usage": {"calls": 4, "cache_hits": 1, "input_tokens": 900, "output_tokens": 80}, "propagated": 1}


def test_buckets_and_counts(sites):
    assert [bucket(s) for s in sites] == ["likely_real", "dismissed", "dismissed", "needs_review", "prefiltered", "error", "not_triaged"]
    assert counts(sites) == {"likely_real": 1, "needs_review": 1, "dismissed": 2, "prefiltered": 1, "not_triaged": 1, "error": 1}
    assert stitched_counts(sites) == {"total": 2, "likely_real": 1, "dismissed": 1}


# ------------------------------------------------------------------------ JSON


def test_json_carries_the_path_the_edges_and_the_evidence(sites):
    data = json.loads(json.dumps(build_json(META, sites)))  # must be serializable
    assert data["schema_version"] == SCHEMA_VERSION == 2
    assert data["meta"]["counts"]["dismissed"] == 2 and data["meta"]["stitched"]["total"] == 2
    real = data["sites"][0]
    assert real["kind"] == "path" and real["stitched"] is True and real["bucket"] == "likely_real"
    assert [s["kind"] for s in real["steps"]] == ["source", "call", "entry", "sink"]
    assert real["edges"] == [{"call_index": 1, "entry_index": 2, "callee": "run_ping", "candidates": 1}]
    assert real["assessment"]["edges"][0]["note"] == "import helpers resolves it"
    assert data["sites"][3]["kind"] == "pattern" and data["sites"][3]["steps"] == []


# -------------------------------------------------------------------- Markdown


def test_markdown_explains_the_verdicts_and_keeps_dismissals_visible(sites):
    md = render_markdown(META, sites)
    assert "| Likely real | 1 |" in md and "| Dismissed by the LLM | 2 |" in md
    assert "Stitched paths (joined across files by function name): 2, of which 1 likely real" in md
    assert "## Likely real (1)" in md and "## Needs human review (1)" in md and "## Dismissed by the LLM (2)" in md
    assert "stitched across files" in md and "host reaches the shell" in md
    assert "| Edge | Resolves to callee | Call site reachable | Taint preserved | Evidence |" in md
    assert "| 1 `run_ping` | yes | yes | yes | import helpers resolves it |" in md
    assert "Path: source `views.py:7` → sink `helpers.py:6` (4 steps), crossing `views.py` → `helpers.py`" in md
    # dismissals stay listed with their reasons, with pipes escaped so the table survives
    assert "the import points at module other \\| not helpers *(stitched)*" in md
    assert "guard at line 7 *(propagated)*" in md
    assert "Neutralized at step 2" not in md  # only shown for blocks that list a path (likely real / review)
    assert "- `tests/test_x.py:1` (CWE-78): test path (tests/)" in md and "model refused" in md and "dry run" in md


def test_markdown_for_a_run_without_a_model_says_so(sites):
    md = render_markdown({**META, "model": None}, sites)
    assert "Model: none (no triage)" in md


# ------------------------------------------------------------------------ SARIF


def test_sarif_is_valid_against_the_official_schema(sites):
    schema = json.loads(SARIF_SCHEMA.read_text())
    sarif = build_sarif(META, sites, "file:///work/app/")
    jsonschema.Draft4Validator(schema).validate(sarif)  # raises with a precise message if invalid


def test_sarif_keeps_every_finding_and_annotates_instead_of_deleting(sites):
    sarif = build_sarif(META, sites, "file:///work/app/")
    run = sarif["runs"][0]
    assert len(run["results"]) == sum(len(s.findings) for s in sites)
    by_rule = {r["ruleId"]: r for r in run["results"]}

    likely_real = [r for r in run["results"] if r["properties"]["smartgrep"].get("verdict") == "true_positive"]
    assert len(likely_real) == 1 and "suppressions" not in likely_real[0]  # confirmed findings are never suppressed
    dismissed = [r for r in run["results"] if r["properties"]["smartgrep"].get("verdict") == "false_positive"]
    assert len(dismissed) == 2
    for r in dismissed:  # an AI dismissal is "under review", not final
        [sup] = r["suppressions"]
        assert sup["kind"] == "external" and sup["status"] == "underReview" and sup["justification"].startswith("Dismissed by LLM triage:")
    [skipped] = [r for r in run["results"] if r["ruleId"] == "skipme"]
    assert skipped["suppressions"][0]["status"] == "accepted"  # a configured policy, not a model's opinion
    assert "suppressions" not in by_rule["audit"]  # uncertain stays visible
    for r in run["results"]:
        assert r["ruleIndex"] == next(i for i, rule in enumerate(run["tool"]["driver"]["rules"]) if rule["id"] == r["ruleId"])


def test_sarif_code_flows_include_the_stitched_entry_step_and_edge_answers(sites):
    run = build_sarif(META, sites, "file:///work/app/")["runs"][0]
    stitched = next(r for r in run["results"] if r["properties"]["smartgrep"]["stitched"] and r["properties"]["smartgrep"].get("verdict") == "true_positive")
    flow = stitched["codeFlows"][0]["threadFlows"][0]["locations"]
    assert [loc["location"]["message"]["text"].split(":")[0] for loc in flow] == ["source", "call", "entry", "sink"]
    props = stitched["properties"]["smartgrep"]
    assert props["edges"][0]["taint_preserved"] == "yes" and props["neutralized_at_step"] == 0
    assert stitched["fingerprints"] == {"matchBasedId/v1": stitched["fingerprints"]["matchBasedId/v1"]}


def test_non_ascii_explanations_survive_every_output(tmp_path, sites):
    sites[0].assessment.explanation = "zażółć gęślą jaźń ✓"
    write_reports(tmp_path, META, sites)
    for name in ("findings.json", "report.md", "results.sarif"):
        assert "zażółć gęślą jaźń ✓" in (tmp_path / name).read_text(encoding="utf-8")


def test_write_reports_produces_all_three_files(tmp_path, sites):
    write_reports(tmp_path / "nested" / "out", META, sites)
    names = sorted(p.name for p in (tmp_path / "nested" / "out").iterdir())
    assert names == ["findings.json", "report.md", "results.sarif"]
    assert json.loads((tmp_path / "nested" / "out" / "results.sarif").read_text())["version"] == "2.1.0"
