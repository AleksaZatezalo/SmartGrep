"""Tests for `smartgrep.bench.case` and `smartgrep.bench.matching`: reading regions, clauses and
labels, matching sites against them, and loading cases and benchmarks.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from smartgrep.bench.case import (
    BenchmarkError, Clause, Region, load_benchmark, load_case, parse_clause, parse_region,
)
from smartgrep.bench.matching import clause_matches, label_site
from smartgrep.models import Span, Step

from conftest import make_finding, make_path_finding, make_site, make_stitched_finding


# ---------------------------------------------------------------------------- regions


@pytest.mark.parametrize(
    "text, expected",
    [
        ("a.py", Region("a.py")),
        ("a.py:3", Region("a.py", 3, 3)),
        ("a.py:3-7", Region("a.py", 3, 7)),
        ("./pkg/a.py:2", Region("pkg/a.py", 2, 2)),
        ({"path": "a.py", "lines": [2, 4]}, Region("a.py", 2, 4)),
        ({"path": "a.py"}, Region("a.py")),
    ],
)
def test_regions_can_be_written_as_a_path_a_line_a_range_or_an_object(text, expected):
    assert parse_region(text, "x") == expected


@pytest.mark.parametrize("bad", ["a.py:7-3", "a.py:0", {"path": "a.py", "lines": [3]}, {"path": "a.py", "extra": 1}, 5])
def test_malformed_regions_are_rejected(bad):
    with pytest.raises(BenchmarkError):
        parse_region(bad, "where")


def test_a_region_covers_a_span_that_overlaps_it_in_the_same_file():
    r = Region("a.py", 10, 12)
    assert r.covers("a.py", 12, 14) and r.covers("a.py", 8, 10) and r.covers("a.py", 11, 11)
    assert not r.covers("a.py", 13, 14) and not r.covers("a.py", 1, 9) and not r.covers("b.py", 10, 12)
    assert Region("a.py").covers("a.py", 500, 501)  # no lines given: the whole file


def test_regions_print_the_way_they_are_written():
    assert [str(Region("a.py")), str(Region("a.py", 3, 3)), str(Region("a.py", 3, 7))] == ["a.py", "a.py:3", "a.py:3-7"]


# ----------------------------------------------------------------------------- clauses


def test_a_clause_needs_something_to_match_on():
    with pytest.raises(BenchmarkError, match="at least one of"):
        parse_clause({"site": "path"}, "c")


def test_a_clause_rejects_an_unknown_site_kind_and_unknown_keys():
    with pytest.raises(BenchmarkError, match="'site' must be one of"):
        parse_clause({"site": "weird", "sink": "a.py:1"}, "c")
    with pytest.raises(BenchmarkError, match="unknown key 'snk'"):
        parse_clause({"snk": "a.py:1"}, "c")


def test_a_pattern_site_has_no_source_to_match():
    with pytest.raises(BenchmarkError, match="no source"):
        parse_clause({"site": "pattern", "source": "a.py:1", "sink": "a.py:2"}, "c")


# --------------------------------------------------------------------------- matching


def path_site(**kw):
    """A path site from a.py:5 to a.py:9, passing through a.py:7."""
    return make_site(make_path_finding(src=("a.py", 5), sink=("a.py", 9), middle=[("var", "a.py", 7)], **kw))


def test_a_path_matches_on_where_it_starts_and_where_it_ends():
    site = path_site()
    assert clause_matches(Clause(source=Region("a.py", 5, 5), sink=Region("a.py", 9, 9)), site)
    assert not clause_matches(Clause(source=Region("a.py", 6, 6), sink=Region("a.py", 9, 9)), site)
    assert not clause_matches(Clause(source=Region("a.py", 5, 5), sink=Region("a.py", 10, 10)), site)


def test_every_part_of_a_clause_has_to_hold():
    site = path_site()
    assert clause_matches(Clause(sink=Region("a.py", 9, 9)), site)
    assert clause_matches(Clause(source=Region("a.py", 5, 5)), site)
    assert not clause_matches(Clause(source=Region("a.py", 5, 5), through=Region("a.py", 20, 20)), site)


def test_through_matches_any_step_of_the_path():
    site = path_site()
    for line in (5, 7, 9):
        assert clause_matches(Clause(through=Region("a.py", line, line)), site)
    assert not clause_matches(Clause(through=Region("a.py", 8, 8)), site)


def test_a_sink_spanning_several_lines_matches_a_region_touching_any_of_them():
    sink = Step("sink", Span("a.py", 9, 1, 11, 5), "x")
    src = Step("source", Span("a.py", 5, 1, 5, 9), "x")
    site = make_site(make_finding(path="a.py", line=9, trace=(src, sink)))
    assert clause_matches(Clause(sink=Region("a.py", 10, 10)), site)
    assert not clause_matches(Clause(sink=Region("a.py", 12, 12)), site)


def test_site_kinds_tell_apart_plain_stitched_and_pattern_sites():
    plain, stitched = path_site(), make_site(make_stitched_finding())
    pattern = make_site(make_finding(path="a.py", line=6))
    everywhere = {"path": Region("a.py"), "stitched": Region("helpers.py")}
    cases = {
        "any": (True, True, True), "path": (True, True, False), "stitched": (False, True, False),
        "unstitched": (True, False, False), "pattern": (False, False, True),
    }
    for kind, (on_plain, on_stitched, on_pattern) in cases.items():
        assert clause_matches(Clause(site=kind, through=everywhere["path"]), plain) is on_plain, kind
        assert clause_matches(Clause(site=kind, through=everywhere["stitched"]), stitched) is on_stitched, kind
        assert clause_matches(Clause(site=kind, through=everywhere["path"]), pattern) is on_pattern, kind


def test_a_stitched_path_is_matched_by_its_caller_and_its_callee():
    site = make_site(make_stitched_finding(src_line=7, call_line=8, entry_line=5, sink_line=6))
    assert clause_matches(Clause(source=Region("views.py", 7, 7), sink=Region("helpers.py", 6, 6)), site)
    assert clause_matches(Clause(through=Region("views.py", 8, 8)), site)  # the call
    assert clause_matches(Clause(through=Region("helpers.py", 5, 5)), site)  # the callee's entry
    # the same callee reached from a different caller is a different path
    assert not clause_matches(Clause(source=Region("other.py", 7, 7), sink=Region("helpers.py", 6, 6)), site)


def test_a_pattern_site_is_matched_by_the_location_it_flags():
    site = make_site(make_finding(path="a.py", line=6, end_line=7))
    assert clause_matches(Clause(site="pattern", sink=Region("a.py", 7, 7)), site)
    assert clause_matches(Clause(through=Region("a.py", 6, 6)), site)
    assert not clause_matches(Clause(sink=Region("a.py", 8, 8)), site)
    assert not clause_matches(Clause(source=Region("a.py", 6, 6)), site)  # it has no source


# ------------------------------------------------------------------------------ labels


def case_with(tmp_path: Path, vulns, decoys=(), **extra) -> Path:
    """Write a ``case.json`` and a 20-line ``a.py`` under `tmp_path`; returns the case file."""
    code = tmp_path / "code"
    code.mkdir(exist_ok=True)
    (code / "a.py").write_text("\n".join(f"line {i}" for i in range(1, 21)) + "\n")
    path = tmp_path / "case.json"
    path.write_text(json.dumps({"id": "c1", "root": "code", "vulnerabilities": vulns, "decoys": list(decoys), **extra}))
    return path


def vuln(id="v", **match):
    """A vulnerability label with one clause (by default a sink at a.py:9)."""
    return {"id": id, "match": [match or {"sink": "a.py:9"}]}


def test_a_site_matching_a_vulnerability_is_real_and_one_matching_a_decoy_is_not(tmp_path):
    case = load_case(case_with(tmp_path, [vuln("v1", sink="a.py:9")], [{"id": "d1", "why": "x", "match": [{"sink": "a.py:15"}]}]))
    real = make_site(make_path_finding(src=("a.py", 5), sink=("a.py", 9)))
    fake = make_site(make_path_finding(src=("a.py", 12), sink=("a.py", 15)))
    other = make_site(make_path_finding(src=("a.py", 1), sink=("a.py", 3)))
    m_real, m_fake, m_other = (label_site(case, s) for s in (real, fake, other))
    assert (m_real.outcome, m_real.vulnerabilities) == ("tp", ("v1",))
    assert (m_fake.outcome, m_fake.decoys) == ("decoy", ("d1",))
    assert m_other.outcome == "unlabelled"


def test_a_vulnerability_wins_over_a_decoy_and_the_overlap_is_flagged(tmp_path):
    case = load_case(case_with(tmp_path, [vuln("v1", sink="a.py:9")], [{"id": "d1", "why": "x", "match": [{"sink": "a.py:9"}]}]))
    m = label_site(case, make_site(make_path_finding(src=("a.py", 5), sink=("a.py", 9))))
    assert (m.outcome, m.ambiguous) == ("tp", True)


def test_a_label_with_several_clauses_matches_if_any_of_them_does(tmp_path):
    label = {"id": "v1", "match": [{"sink": "a.py:3"}, {"sink": "a.py:9"}]}
    case = load_case(case_with(tmp_path, [label]))
    assert label_site(case, make_site(make_path_finding(sink=("a.py", 3)))).vulnerabilities == ("v1",)
    assert label_site(case, make_site(make_path_finding(sink=("a.py", 9)))).vulnerabilities == ("v1",)
    assert label_site(case, make_site(make_path_finding(sink=("a.py", 4)))).vulnerabilities == ()


# ----------------------------------------------------------------------- loading cases


def test_a_valid_case_loads_with_scope_rules_and_paths_resolved(tmp_path):
    (tmp_path / "r.yaml").write_text("rules: []\n")
    path = case_with(
        tmp_path, [vuln()], [{"id": "d", "why": "w", "match": [{"sink": "a.py:15"}]}],
        scope={"cwe": ["78", "cwe-89", "CWE-78: OS Command Injection"]}, rules=["r.yaml"], exclude=["x/"], language="python",
        description="d",
    )
    case = load_case(path)
    assert case.id == "c1" and case.root == (tmp_path / "code").resolve() and case.language == "python"
    assert case.scope_cwes == ("CWE-78", "CWE-89")  # normalised, de-duplicated, in order
    assert case.rules == ((tmp_path / "r.yaml").resolve(),) and case.excludes == ("x/",)
    assert [v.id for v in case.vulnerabilities] == ["v"] and [d.id for d in case.decoys] == ["d"]


@pytest.mark.parametrize(
    "mutate, message",
    [
        (lambda d: d.update(root="nope"), "is not a directory"),
        (lambda d: d.update(vulnerabilities=[]), "at least one vulnerability"),
        (lambda d: d.update(frobnicate=1), "unknown key 'frobnicate'"),
        (lambda d: d.pop("root"), "missing 'root'"),
        (lambda d: d.update(vulnerabilities=[vuln("v", sink="missing.py:1")]), "missing.py does not exist"),
        (lambda d: d.update(vulnerabilities=[vuln("v", sink="a.py:15-99")]), "runs past the end of the file \\(20 lines\\)"),
        (lambda d: d.update(vulnerabilities=[vuln("v"), vuln("v")]), "duplicate vulnerabilities id 'v'"),
        (lambda d: d.update(decoys=[{"id": "v", "why": "x", "match": [{"sink": "a.py:1"}]}]), "both a vulnerability and a decoy"),
        (lambda d: d.update(scope={"cwe": ["injection"]}), "scope.cwe: not a CWE id"),
        (lambda d: d.update(scope={"rules": []}), "unknown key 'rules'"),
        (lambda d: d.update(rules=["gone.yaml"]), "rules not found"),
        (lambda d: d.update(vulnerabilities=[{"id": "v", "match": []}]), "non-empty list of clauses"),
        (lambda d: d.update(vulnerabilities=[{"id": "v", "match": [{"sink": "a.py:1", "site": "x"}]}]), "'site' must be one of"),
    ],
)
def test_a_broken_case_says_what_is_wrong_and_where(tmp_path, mutate, message):
    path = case_with(tmp_path, [vuln()])
    data = json.loads(path.read_text())
    mutate(data)
    path.write_text(json.dumps(data))
    with pytest.raises(BenchmarkError, match=message):
        load_case(path)


def test_a_case_that_is_not_json_is_reported_as_such(tmp_path):
    path = tmp_path / "case.json"
    path.write_text("{nope")
    with pytest.raises(BenchmarkError, match="cannot read case file"):
        load_case(path)


def test_checking_labels_against_the_files_can_be_turned_off(tmp_path):
    path = case_with(tmp_path, [vuln("v", sink="a.py:15-99")])
    assert load_case(path, check_files=False).vulnerabilities[0].id == "v"


# ------------------------------------------------------------------- loading benchmarks


def benchmark_of(tmp_path: Path, *ids: str) -> Path:
    """Write a ``benchmark.json`` and one case per id under `tmp_path`; returns the benchmark file."""
    cases = []
    for cid in ids:
        d = tmp_path / cid
        d.mkdir()
        p = case_with(d, [vuln()])
        data = json.loads(p.read_text())
        data["id"] = cid
        p.write_text(json.dumps(data))
        cases.append(f"{cid}/case.json")
    (tmp_path / "benchmark.json").write_text(json.dumps({"name": "bm", "description": "about it", "cases": cases}))
    return tmp_path / "benchmark.json"


def test_a_benchmark_loads_from_its_file_its_directory_or_a_single_case(tmp_path):
    bm = benchmark_of(tmp_path, "one", "two")
    for source in (bm, bm.parent):
        loaded = load_benchmark(source)
        assert loaded.name == "bm" and [c.id for c in loaded.cases] == ["one", "two"] and loaded.description == "about it"
    single = load_benchmark(tmp_path / "one" / "case.json")
    assert single.name == "one" and [c.id for c in single.cases] == ["one"]


def test_a_directory_holding_only_a_case_file_is_a_one_case_benchmark(tmp_path):
    path = case_with(tmp_path, [vuln()])
    loaded = load_benchmark(path.parent)
    assert loaded.name == "c1" and [c.id for c in loaded.cases] == ["c1"]


def test_selecting_cases_keeps_the_benchmark_order_and_rejects_unknown_ids(tmp_path):
    loaded = load_benchmark(benchmark_of(tmp_path, "one", "two", "three"))
    assert [c.id for c in loaded.select(["three", "one"]).cases] == ["one", "three"]
    with pytest.raises(BenchmarkError, match="no such case: nine .*cases: one, three, two"):
        loaded.select(["nine"])


def test_a_benchmark_needs_cases_with_distinct_ids(tmp_path):
    bm = benchmark_of(tmp_path, "one", "two")
    data = json.loads(bm.read_text())
    data["cases"] = ["one/case.json", "one/case.json"]
    bm.write_text(json.dumps(data))
    with pytest.raises(BenchmarkError, match="duplicate case id 'one'"):
        load_benchmark(bm)
    data["cases"] = []
    bm.write_text(json.dumps(data))
    with pytest.raises(BenchmarkError, match="non-empty list"):
        load_benchmark(bm)
    with pytest.raises(BenchmarkError, match="benchmark not found"):
        load_benchmark(tmp_path / "nowhere")
