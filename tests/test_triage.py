"""Tests for `smartgrep.triage`: reconciling verdicts with the model's own evidence, running sites
(caching, concurrency, errors, aborts) and propagating a harmless source to the other paths from it.
"""

from __future__ import annotations

import json

import pytest

from smartgrep.llm import FatalLLMError, LLMError
from smartgrep.models import Assessment, EdgeAssessment
from smartgrep.triage import reconcile, run_triage, to_assessment, write_prompts

from conftest import (
    DEFAULT_REPLY, FakeLLM, edge_reply, make_finding, make_path_finding, make_site, make_stitched_finding,
)


def path_site(prompt="site", src=("a.py", 5), sink=("a.py", 9), **kw):
    """A pending path site from `src` to `sink`, with `prompt`. The rule id differs per sink, so sites do not merge."""
    s = make_site(make_path_finding(src=src, sink=sink, rule=f"r-{sink[0]}-{sink[1]}"), **kw)
    s.prompt = prompt
    return s


def pattern_site(prompt="pattern", line=20):
    """A pending pattern site (no path) at b.py:`line`."""
    s = make_site(make_finding(path="b.py", line=line, rule=f"p{line}"))
    s.prompt = prompt
    return s


def stitched_site(prompt="stitched"):
    """A pending stitched site, which has one call edge."""
    s = make_site(make_stitched_finding())
    s.prompt = prompt
    return s


def assessment(verdict="true_positive", confidence="high", step=0, edges=()):
    """An `Assessment` to feed `reconcile`; `step` is the neutralizing step it names (0 for none)."""
    return Assessment(verdict, confidence, "because", neutralized_at_step=step, edges=list(edges))


def ea(edge=1, resolves="yes", reachable="yes", preserved="yes"):
    """An `EdgeAssessment` for edge number `edge`."""
    return EdgeAssessment(edge, resolves, reachable, preserved, "n")


# ------------------------------------------------------------------- to_assessment


def test_to_assessment_maps_every_field():
    reply = {**DEFAULT_REPLY, "neutralized_at_step": 3, "edges": [edge_reply(1, "no", "yes", "unsure", " note ")], "explanation": "  why  "}
    a = to_assessment(reply, origin="cache", model="m")
    assert (a.verdict, a.confidence, a.neutralized_at_step, a.explanation, a.origin, a.model) == ("true_positive", "high", 3, "why", "cache", "m")
    assert a.edges == [EdgeAssessment(1, "no", "yes", "unsure", "note")]


# ---------------------------------------------------------------------- reconcile


def test_a_clean_stitched_true_positive_is_left_alone():
    site, a = stitched_site(), assessment(edges=[ea()])
    assert reconcile(a, site) is False
    assert (a.verdict, a.confidence) == ("true_positive", "high")


@pytest.mark.parametrize("which", ["resolves", "reachable", "preserved"])
def test_a_true_positive_with_a_no_on_any_edge_answer_is_downgraded_to_uncertain(which):
    a = assessment(edges=[ea(**{which: "no"})])
    assert reconcile(a, stitched_site()) is True
    assert (a.verdict, a.confidence) == ("uncertain", "low")
    assert "downgraded" in a.explanation and "SmartGrep" in a.explanation


def test_a_true_positive_that_also_names_a_neutralizing_step_is_downgraded():
    a = assessment(step=3)
    path = path_site()
    assert reconcile(a, path) is True and a.verdict == "uncertain"
    assert "step 3" in a.explanation


def test_unsure_answers_cap_the_confidence_at_medium_but_keep_the_verdict():
    a = assessment(edges=[ea(preserved="unsure")])
    assert reconcile(a, stitched_site()) is True
    assert (a.verdict, a.confidence) == ("true_positive", "medium")
    low = assessment(confidence="low", edges=[ea(preserved="unsure")])
    reconcile(low, stitched_site())
    assert low.confidence == "low"  # only ever lowered


def test_an_edge_the_model_skipped_counts_as_unsure_and_is_called_out():
    a = assessment(edges=[])
    assert reconcile(a, stitched_site()) is True
    assert a.confidence == "medium" and "edge 1 was not assessed" in a.explanation


def test_answers_for_edges_that_do_not_exist_are_dropped_and_the_rest_sorted():
    a = assessment(edges=[ea(edge=5), ea(edge=1)])
    reconcile(a, stitched_site())
    assert [e.edge for e in a.edges] == [1]


def test_false_positives_are_never_upgraded():
    a = assessment("false_positive", edges=[ea(resolves="no")])
    assert reconcile(a, stitched_site()) is False
    assert a.verdict == "false_positive"


def test_a_path_without_edges_needs_nothing_from_the_edge_answers():
    a = assessment(edges=[ea()])  # the model returned a stray edge for an ordinary path
    assert reconcile(a, path_site()) is False
    assert a.edges == []


# ------------------------------------------------------------------- run_triage


def test_every_pending_site_gets_an_assessment_and_usage_is_summed():
    sites = [path_site(f"s{i}", sink=("a.py", 10 + i), src=("a.py", 100 + i)) for i in range(5)]
    llm = FakeLLM()
    stats = run_triage(sites, llm, concurrency=3)
    assert all(s.status == "triaged" and s.assessment.origin == "llm" for s in sites)
    assert stats.usage.calls == 5 and stats.usage.input_tokens == 500 and stats.errors == 0
    assert len(llm.calls) == 5


def test_progress_is_reported_for_every_site():
    seen = []
    run_triage([path_site("a"), pattern_site("b")], FakeLLM(), concurrency=1, progress=lambda d, t, s: seen.append((d, t)))
    assert seen == [(1, 2), (2, 2)]


def test_the_model_sees_the_system_prompt_and_the_sites_prompt():
    llm = FakeLLM()
    run_triage([path_site("THE PROMPT")], llm, system="THE SYSTEM")
    assert llm.calls == [("THE SYSTEM", "THE PROMPT")]


def test_sites_that_are_not_pending_are_left_alone():
    done, filtered = path_site("done"), path_site("filtered", sink=("a.py", 99))
    filtered.status, filtered.reason = "prefiltered", "test file"
    llm = FakeLLM()
    run_triage([filtered, done], llm)
    assert filtered.status == "prefiltered" and len(llm.calls) == 1


def test_stitched_edge_answers_flow_through_and_are_reconciled():
    site = stitched_site("collision")
    llm = FakeLLM({"collision": {"verdict": "true_positive", "edges": [edge_reply(1, resolves="no")]}})
    stats = run_triage([site], llm)
    assert site.assessment.verdict == "uncertain" and stats.reconciled == 1
    assert site.assessment.edges[0].resolves_to_callee == "no"


def test_dry_run_calls_nothing_and_says_so():
    sites = [path_site("a"), pattern_site("b")]
    llm = FakeLLM()
    run_triage(sites, llm, dry_run=True)
    assert llm.calls == [] and all(s.status == "not_triaged" and s.reason == "dry run" for s in sites)
    run_triage([path_site()], None, dry_run=True)  # no client needed


def test_a_client_is_required_for_a_real_run():
    with pytest.raises(ValueError, match="LLM client"):
        run_triage([path_site()], None)


def test_max_sites_keeps_the_highest_priority_ones():
    high = make_site(make_path_finding(sink=("a.py", 9), severity="ERROR", rule="hi"))
    low = make_site(make_finding(path="b.py", line=1, severity="WARNING", rule="lo"))
    high.prompt, low.prompt = "HIGH", "LOW"
    llm = FakeLLM()
    run_triage([low, high], llm, max_sites=1)
    assert [c[1] for c in llm.calls] == ["HIGH"]
    assert low.status == "not_triaged" and "--max-sites" in low.reason


def test_one_failing_request_does_not_lose_the_rest():
    sites = [path_site("ok1"), path_site("BAD", sink=("a.py", 11), src=("a.py", 3)), path_site("ok2", sink=("a.py", 12), src=("a.py", 4))]
    stats = run_triage(sites, FakeLLM({"BAD": LLMError("model refused")}), concurrency=1)
    statuses = {s.prompt: s.status for s in sites}
    assert statuses == {"ok1": "triaged", "BAD": "error", "ok2": "triaged"} and stats.errors == 1
    assert "model refused" in next(s for s in sites if s.prompt == "BAD").reason


def test_a_bug_while_handling_one_site_is_reported_as_that_sites_error():
    ok, boom = path_site("ok"), path_site("boom", sink=("a.py", 11), src=("a.py", 3))
    stats = run_triage([ok, boom], FakeLLM({"boom": ValueError("oops")}), concurrency=1)
    assert stats.errors == 1 and ok.status == "triaged"
    assert boom.status == "error" and boom.reason == "ValueError: oops"


def test_a_fatal_error_stops_the_run_and_marks_the_rest_not_triaged():
    sites = [path_site(f"s{i}", sink=("a.py", 10 + i), src=("a.py", 100 + i)) for i in range(4)]
    llm = FakeLLM({"s0": FatalLLMError("AuthenticationError: bad key")})
    stats = run_triage(sites, llm, concurrency=1)
    assert stats.aborted == "AuthenticationError: bad key"
    assert all(s.status == "not_triaged" and "aborted" in s.reason for s in sites)
    assert len(llm.calls) == 1  # nothing was sent after the failure


# --------------------------------------------------------- source propagation


def _fp(source_fp=True):
    """A scripted reply that dismisses a path. With `source_fp` it blames the taint source."""
    return {"verdict": "false_positive", "source_is_false_positive": source_fp, "confidence": "high", "explanation": "the source is config"}


def test_a_source_judged_not_attacker_controlled_rejects_other_paths_from_it_without_a_call():
    a = path_site("FIRST", src=("cfg.py", 3), sink=("a.py", 10))
    b = path_site("SECOND", src=("cfg.py", 3), sink=("a.py", 20))
    c = path_site("THIRD", src=("cfg.py", 7), sink=("a.py", 30))  # a different source is still asked
    llm = FakeLLM({"FIRST": _fp()})
    stats = run_triage([a, b, c], llm, concurrency=1)
    assert [c_[1] for c_ in llm.calls] == ["FIRST", "THIRD"]
    assert b.assessment.origin == "propagated" and b.assessment.verdict == "false_positive"
    assert b.assessment.source_is_false_positive and stats.propagated == 1
    assert c.assessment.origin == "llm"


def test_propagation_needs_the_model_to_have_blamed_the_source():
    a = path_site("FIRST", src=("cfg.py", 3), sink=("a.py", 10))
    b = path_site("SECOND", src=("cfg.py", 3), sink=("a.py", 20))
    llm = FakeLLM({"FIRST": _fp(source_fp=False)})  # false positive for another reason (a sanitizer)
    run_triage([a, b], llm, concurrency=1)
    assert len(llm.calls) == 2


def test_paths_with_corroborating_pattern_findings_are_always_asked():
    a = path_site("FIRST", src=("cfg.py", 3), sink=("a.py", 10))
    b = path_site("SECOND", src=("cfg.py", 3), sink=("a.py", 20))
    b.findings.append(make_finding(path="a.py", line=20, rule="audit"))
    llm = FakeLLM({"FIRST": _fp()})
    run_triage([a, b], llm, concurrency=1)
    assert len(llm.calls) == 2 and b.assessment.origin == "llm"


def test_pattern_sites_are_never_propagated_to():
    a = path_site("FIRST", src=("cfg.py", 3), sink=("a.py", 10))
    p = pattern_site("PATTERN")
    llm = FakeLLM({"FIRST": _fp()})
    run_triage([a, p], llm, concurrency=1)
    assert len(llm.calls) == 2


def test_cached_answers_are_labelled_and_still_feed_propagation(tmp_path):
    from smartgrep.llm import CachedLLM

    inner = FakeLLM({"FIRST": _fp()})
    cached = CachedLLM(inner, tmp_path)
    run_triage([path_site("FIRST", src=("cfg.py", 3), sink=("a.py", 10))], cached, concurrency=1)
    a = path_site("FIRST", src=("cfg.py", 3), sink=("a.py", 10))
    b = path_site("SECOND", src=("cfg.py", 3), sink=("a.py", 20))
    stats = run_triage([a, b], cached, concurrency=1)
    assert a.assessment.origin == "cache" and b.assessment.origin == "propagated"
    assert stats.usage.cache_hits == 1 and len(inner.calls) == 1


def test_many_sites_with_many_workers_are_all_answered_exactly_once():
    sites = [path_site(f"s{i}", sink=("a.py", 10 + i), src=("a.py", 500 + i)) for i in range(40)]
    llm = FakeLLM()
    run_triage(sites, llm, concurrency=8)
    assert sorted(c[1] for c in llm.calls) == sorted(f"s{i}" for i in range(40))
    assert all(s.status == "triaged" for s in sites)


# --------------------------------------------------------------- audit trail


def test_prompts_and_answers_are_written_for_every_prompted_site(tmp_path):
    triaged, stitched = path_site("one"), stitched_site("two")
    skipped = path_site("three", sink=("a.py", 50))
    skipped.status = "prefiltered"
    run_triage([triaged, stitched], FakeLLM({"two": {"edges": [edge_reply()]}}))
    write_prompts([triaged, stitched, skipped, make_site(make_finding())], tmp_path)  # the last has no prompt
    files = {p.name: json.loads(p.read_text()) for p in tmp_path.glob("*.json")}
    assert len(files) == 3
    entry = files[f"{stitched.id}.json"]
    assert entry["prompt"] == "two" and entry["stitched"] is True and entry["kind"] == "path"
    assert entry["assessment"]["edges"][0]["resolves_to_callee"] == "yes"  # nested dataclasses serialized
