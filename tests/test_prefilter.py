"""Tests for `smartgrep.prefilter`: the test/vendored path heuristic, grouping findings into sites,
the scope filters, and the order sites are triaged in.
"""

from __future__ import annotations

import pytest

from smartgrep.prefilter import build_sites, group_sites, path_reason, scope_drop_reason

from conftest import make_finding, make_path_finding, make_stitched_finding


@pytest.mark.parametrize(
    "path, expected",
    [
        ("src/app.py", None),
        ("src/contest.py", None),  # contains "test" but is not a test file
        ("src/latest.py", None),
        ("src/Contest.java", None),
        ("tests/test_app.py", "test path (tests/)"),
        ("pkg/__tests__/a.js", "test path (__tests__/)"),
        ("src/test_utils.py", "test file"),
        ("pkg/handler_test.go", "test file"),
        ("web/app.spec.ts", "test file"),
        ("web/app.test.jsx", "test file"),
        ("src/FooTest.java", "test file"),
        ("spec/models/user_spec.rb", "test path (spec/)"),
        ("web/vendor/lib.js", "vendored or generated path (vendor/)"),
        ("static/app.min.js", "minified file"),
    ],
)
def test_path_reason(path, expected):
    assert path_reason(path) == expected


# ------------------------------------------------------------------ taint paths


def test_findings_with_the_same_source_and_sink_are_one_path_whatever_the_rule():
    sites = group_sites([make_path_finding(rule="r1"), make_path_finding(rule="r2")])
    assert len(sites) == 1
    assert sites[0].kind == "path" and {f.rule_id for f in sites[0].findings} == {"r1", "r2"}


def test_rules_that_report_slightly_different_spans_of_one_statement_are_one_path():
    from smartgrep.models import Span, Step

    a = make_path_finding(rule="r1")
    b = make_path_finding(rule="r2")
    sink = b.trace[-1]
    b.trace = (*b.trace[:-1], Step(sink.kind, Span(sink.span.path, sink.span.line, 9, sink.span.line, 40), sink.text))  # another column span
    assert len(group_sites([a, b])) == 1


def test_different_sources_into_the_same_sink_are_separate_paths():
    sites = group_sites([make_path_finding(src=("a.py", 3), rule="r1"), make_path_finding(src=("a.py", 4), rule="r2")])
    assert len(sites) == 2


def test_the_most_detailed_trace_represents_the_path():
    short = make_path_finding(rule="r1")
    long = make_path_finding(rule="r2", middle=[("var", "a.py", 6), ("var", "a.py", 7)])
    [site] = group_sites([short, long])
    assert site.path_finding is long and len(site.steps) == 4


def test_a_path_site_is_located_at_its_sink_even_when_it_starts_in_another_file():
    [site] = group_sites([make_stitched_finding(caller="views.py", callee="helpers.py", sink_line=6)])
    assert (site.path, site.line) == ("helpers.py", 6)
    assert site.stitched and site.kind == "path"
    assert site.source_keys() == {("views.py", 7, 1)}


def test_pattern_finding_on_the_sink_of_an_ordinary_path_rides_along_as_corroboration():
    path = make_path_finding(sink=("a.py", 9), rule="taint")
    audit = make_finding(path="a.py", line=9, rule="audit", cwe=("CWE-78",))
    [site] = group_sites([path, audit])
    assert {f.rule_id for f in site.findings} == {"taint", "audit"}
    assert site.has_pattern_findings and site.kind == "path"


def test_pattern_finding_with_another_cwe_or_line_stays_separate():
    path = make_path_finding(sink=("a.py", 9), rule="taint")
    other_cwe = make_finding(path="a.py", line=9, rule="x", cwe=("CWE-79",))
    elsewhere = make_finding(path="a.py", line=40, rule="y", cwe=("CWE-78",))
    sites = group_sites([path, other_cwe, elsewhere])
    assert sorted(s.kind for s in sites) == ["path", "pattern", "pattern"]


def test_a_stitched_path_does_not_absorb_the_callees_own_finding():
    # The callee's finding is also the evidence for the join. It must keep its own verdict:
    # the join can be wrong while the callee is still dangerous.
    stitched = make_stitched_finding(callee="helpers.py", sink_line=6)
    callee_own = make_finding(path="helpers.py", line=6, rule="audit", cwe=("CWE-78",))
    sites = group_sites([stitched, callee_own])
    assert sorted((s.kind, s.stitched) for s in sites) == [("path", True), ("pattern", False)]


def test_adding_a_corroborating_finding_changes_the_site_id_consistently():
    path = make_path_finding(rule="taint")
    audit = make_finding(path="a.py", line=9, rule="audit", cwe=("CWE-78",))
    [with_audit] = group_sites([path, audit])
    [alone] = group_sites([path])
    assert with_audit.id != alone.id
    assert group_sites([path, audit])[0].id == with_audit.id


# ---------------------------------------------------------------- pattern sites


def test_overlapping_findings_for_the_same_cwe_become_one_site():
    # The real python rule pack fires several overlapping rules on a single os.system call.
    findings = [make_finding(line=19, rule=r) for r in ("flask.os-system", "lang.system-call", "lang.system-call-audit")]
    [site] = group_sites(findings)
    assert site.kind == "pattern" and len(site.findings) == 3


def test_different_cwes_on_the_same_line_stay_separate():
    sites = group_sites([make_finding(line=5, cwe=("CWE-78",)), make_finding(line=5, cwe=("CWE-79",), rule="other")])
    assert sorted(s.cwe for s in sites) == ["CWE-78", "CWE-79"]


def test_distant_findings_and_different_files_stay_separate():
    sites = group_sites([
        make_finding(line=10), make_finding(line=30, rule="r2"),
        make_finding(path="other.py", line=10, rule="r3"),
    ])
    assert len(sites) == 3


def test_a_multiline_match_absorbs_a_finding_inside_its_range():
    [site] = group_sites([make_finding(line=10, end_line=14, rule="r1"), make_finding(line=12, rule="r2")])
    assert (site.line, site.end_line) == (10, 14)


def test_findings_without_a_cwe_only_merge_with_the_same_rule():
    a = make_finding(line=5, cwe=(), rule="r1")
    b = make_finding(line=5, cwe=(), rule="r2")
    c = make_finding(line=5, cwe=(), rule="r1", uid="other-uid")
    sites = group_sites([a, b, c])
    assert sorted(len(s.findings) for s in sites) == [1, 2]
    assert all(s.cwe is None for s in sites)


# ----------------------------------------------------------------- scope filters


def test_scope_filters_count_what_they_drop_and_keep_uncategorized_rules():
    findings = [
        make_finding(line=1, uid="a", category="security"),
        make_finding(line=2, uid="b", category="best-practice", rule="bp"),
        make_finding(line=3, uid="c", category=None, rule="custom"),
        make_finding(line=4, uid="d", severity="INFO", rule="low"),
        make_finding(line=5, uid="a", category="security"),  # duplicate fingerprint
    ]
    sites, dropped = build_sites(findings, categories={"security"}, min_severity="WARNING")
    assert dropped == {"category": 1, "severity": 1, "duplicate": 1}
    assert sorted(f.uid for s in sites for f in s.findings) == ["a", "c"]


def test_scope_drop_reason_is_shared_with_the_stitcher():
    assert scope_drop_reason(make_finding(category="performance"), {"security"}, None) == "category"
    assert scope_drop_reason(make_finding(severity="INFO"), None, "WARNING") == "severity"
    assert scope_drop_reason(make_finding(category=None), {"security"}, None) is None


def test_category_none_keeps_everything():
    sites, dropped = build_sites([make_finding(category="best-practice")], categories=None)
    assert len(sites) == 1 and dropped == {}


def test_a_cwe_scope_keeps_findings_for_those_weaknesses_and_drops_the_rest():
    findings = [
        make_finding(line=1, uid="a", cwe=("CWE-78",)),
        make_finding(line=20, uid="b", cwe=("CWE-89",), rule="sql"),
        make_finding(line=40, uid="c", cwe=(), rule="no-cwe"),
        make_finding(line=60, uid="d", cwe=("CWE-79", "CWE-78"), rule="two-cwes"),
    ]
    sites, dropped = build_sites(findings, cwes={"CWE-78"})
    assert dropped == {"cwe": 2}  # the SQL finding, and the one that does not say what it is about
    assert sorted(f.uid for s in sites for f in s.findings) == ["a", "d"]  # one of several CWEs is enough
    assert build_sites(findings)[1] == {}  # no scope, no filtering


def test_the_cwe_scope_is_part_of_the_shared_scope_check():
    f = make_finding(cwe=("CWE-89",))
    assert scope_drop_reason(f, None, None, {"CWE-78"}) == "cwe"
    assert scope_drop_reason(f, None, None, {"CWE-89", "CWE-78"}) is None
    assert scope_drop_reason(f, None, None, None) is None


# --------------------------------------------------------------------- prefilter


def test_test_and_vendored_paths_are_kept_but_marked_prefiltered():
    sites, _ = build_sites([make_finding(path="tests/test_x.py", line=1), make_finding(path="src/x.py", line=1)])
    by_path = {s.path: s for s in sites}
    assert by_path["tests/test_x.py"].status == "prefiltered"
    assert "test path" in by_path["tests/test_x.py"].reason
    assert by_path["src/x.py"].status == "pending"


def test_a_path_is_prefiltered_if_either_end_is_in_test_code():
    # a test that calls a function is not a production route to the function's sink
    stitched = make_stitched_finding(caller="tests/test_views.py", callee="helpers.py")
    [site] = build_sites([stitched])[0]
    assert site.status == "prefiltered" and "test path" in site.reason


def test_prefilter_can_be_disabled():
    sites, _ = build_sites([make_finding(path="tests/test_x.py")], prefilter=False)
    assert sites[0].status == "pending"


def test_ordering_severity_then_paths_then_plain_stitched_last():
    warn = make_finding(path="a.py", line=1, severity="WARNING", uid="w", rule="w")
    pattern = make_finding(path="b.py", line=1, severity="ERROR", uid="e1", rule="e1")
    path = make_path_finding(src=("c.py", 1), sink=("c.py", 2), rule="e2", severity="ERROR")
    stitched = make_stitched_finding(severity="ERROR")
    sites, _ = build_sites([warn, pattern, path, stitched])
    assert [(s.kind, s.stitched) for s in sites] == [("path", False), ("path", True), ("pattern", False), ("pattern", False)]
    assert sites[-1].severity == "WARNING"


def test_site_id_is_stable_for_the_same_findings_and_changes_with_them():
    a = group_sites([make_finding(uid="x", line=3)])[0]
    b = group_sites([make_finding(uid="x", line=99)])[0]  # code moved, same fingerprint
    c = group_sites([make_finding(uid="y", line=3)])[0]
    assert a.id == b.id != c.id
