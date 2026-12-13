"""Tests for `smartgrep.stitch`: finding callees, deriving bridge rules, joining flows across files,
and the caps that keep the joins from flooding a run.

Offline, from hand-made findings and the saved scans in ``fixtures/``. The tests marked ``opengrep``
validate and run bridge rules with the real binary.
"""

from __future__ import annotations

import copy
import re
from pathlib import Path

import pytest
import yaml

from smartgrep.models import Scope, Span
from smartgrep.rules import stage_rules
from smartgrep.scanner import find_opengrep, parse_results, run_opengrep
from smartgrep.stitch import (
    SGARG, SGF, Callee, TaintRule, assemble, bridge_rules, collect_callees, known_sinks, load_taint_rules, stitch,
    validate_rules,
)

from conftest import (
    PYCMDI, STITCH, make_finding, make_path_finding, make_stitched_finding, step,
)


def fn(name: str, start: int, end: int, path: str) -> Scope:
    """A function `Scope` named `name`, covering lines `start` to `end` of `path`."""
    return Scope("function", name, start, end, path)


def evidence(path="helpers.py", line=6, fname="run_ping", start=5, end=7, **kw):
    """A pattern-only finding inside a function: the evidence that the function holds a sink."""
    return make_finding(path=path, line=line, rule=kw.pop("rule", "audit"), scopes=(fn(fname, start, end, path),), **kw)


# ----------------------------------------------------------------------- callees


def test_a_function_holding_a_pattern_finding_is_a_callee():
    [c] = collect_callees([evidence()])
    assert (c.name, c.path, c.scope.start_line, c.cwes) == ("run_ping", "helpers.py", 5, {"CWE-78"})
    assert len(c.evidence) == 1


def test_a_path_whose_source_is_inside_the_function_is_self_contained_and_not_a_callee():
    f = make_path_finding(
        src=("a.py", 6), sink=("a.py", 7), scopes=(fn("direct", 5, 8, "a.py"),),
    )
    assert collect_callees([f]) == []


def test_a_path_whose_source_is_the_functions_own_parameter_makes_it_a_callee():
    # Rules such as detect-child-process take function parameters as sources. A parameter is data
    # from the caller, and it sits on the line the function opens on.
    f = make_path_finding(src=("net.js", 5), sink=("net.js", 6), scopes=(fn("runPing", 5, 8, "net.js"),))
    assert [c.name for c in collect_callees([f])] == ["runPing"]


def test_a_path_whose_source_lies_outside_the_function_makes_it_a_callee():
    same_file = make_path_finding(src=("a.py", 20), sink=("a.py", 7), scopes=(fn("run_it", 5, 8, "a.py"),))
    other_file = make_path_finding(src=("views.py", 3), sink=("a.py", 7), scopes=(fn("run_it", 5, 8, "a.py"),))
    assert [c.name for c in collect_callees([same_file])] == ["run_it"]
    assert [c.name for c in collect_callees([other_file])] == ["run_it"]


def test_findings_in_one_function_are_one_callee_with_all_their_evidence():
    a, b = evidence(line=6, rule="r1"), evidence(line=7, rule="r2", cwe=("CWE-89",))
    [c] = collect_callees([a, b])
    assert len(c.evidence) == 2 and c.cwes == {"CWE-78", "CWE-89"}


@pytest.mark.parametrize(
    "finding",
    [
        evidence(path="tests/test_x.py"),  # test code is never a production callee
        evidence(fname="ab"),  # too short to be a meaningful name
        make_finding(path="helpers.py", line=6, scopes=()),  # no enclosing function
        evidence(cwe=()),  # no CWE: cannot match a bridge rule
        make_stitched_finding(),  # stitched findings are not evidence for more stitching
    ],
)
def test_findings_that_cannot_make_a_callee_are_skipped(finding):
    assert collect_callees([finding]) == []


def test_a_constructor_is_called_by_its_class_name():
    f = make_finding(path="svc.py", line=8, scopes=(fn("__init__", 7, 9, "svc.py"), Scope("class", "Database", 3, 20, "svc.py")))
    [c] = collect_callees([f])
    assert c.name == "Database"


# ------------------------------------------------------------------- bridge rules

# A taint rule shaped like the pack's, with a sanitizer, a propagator and an ``interfile`` option.
TAINT = TaintRule(
    origin="python.flask.security.injection.os-system",
    languages=["python"],
    cwes={"CWE-78"},
    spec={
        "id": "os-system",
        "mode": "taint",
        "severity": "ERROR",
        "metadata": {"cwe": ["CWE-78: OS Command Injection"], "category": "security"},
        "pattern-sources": [{"pattern": "request.args.get(...)"}],
        "pattern-sinks": [{"pattern": "os.system(...)"}],
        "pattern-sanitizers": [{"pattern": "$X.isalnum()"}],
        "pattern-propagators": [{"pattern": "$A.append($B)", "from": "$B", "to": "$A"}],
        "options": {"interfile": True, "taint_assume_safe_numbers": True},
    },
)


def callee(name="run_ping", cwes=("CWE-78",), n_evidence=1, path="helpers.py", severity="ERROR") -> Callee:
    """A `Callee` in `path` that holds `n_evidence` flagged operations."""
    sc = fn(name, 5, 9, path)
    return Callee(name, path, sc, set(cwes), [evidence(path=path, fname=name, severity=severity) for _ in range(n_evidence)])


def test_bridge_rule_keeps_the_packs_sources_and_replaces_only_the_sinks():
    [r] = bridge_rules([callee("run_ping"), callee("other_fn")], [TAINT])
    assert r["mode"] == "taint" and r["languages"] == ["python"] and r["severity"] == "ERROR"
    assert r["pattern-sources"] == TAINT.spec["pattern-sources"]
    assert r["pattern-sources"] is not TAINT.spec["pattern-sources"]  # a copy, not shared state
    assert r["pattern-sanitizers"] == TAINT.spec["pattern-sanitizers"]
    assert r["pattern-propagators"] == TAINT.spec["pattern-propagators"]
    assert r["options"] == {"taint_assume_safe_numbers": True}  # the pro-engine-only option is dropped
    assert r["metadata"]["smartgrep_origin"] == TAINT.origin
    assert r["metadata"]["cwe"] == ["CWE-78: OS Command Injection"] and r["metadata"]["category"] == "security"

    [sink] = r["pattern-sinks"]
    patterns = sink["patterns"]
    assert {"pattern": f"{SGF}(..., {SGARG}, ...)"} in patterns[0]["pattern-either"]
    assert {"pattern": f"$SGOBJ.{SGF}(..., {SGARG}, ...)"} in patterns[0]["pattern-either"]
    assert patterns[1]["metavariable-regex"]["regex"] == "^(?:other_fn|run_ping)$"
    assert patterns[2] == {"focus-metavariable": SGARG}


def test_bridge_rule_escapes_function_names_for_the_regex():
    [r] = bridge_rules([callee("$handler"), callee("a.b")], [TAINT])
    regex = r["pattern-sinks"][0]["patterns"][1]["metavariable-regex"]["regex"]
    assert re.fullmatch(regex, "$handler") and re.fullmatch(regex, "a.b") and not re.fullmatch(regex, "axb")


def test_no_bridge_rule_without_a_callee_of_the_same_cwe():
    assert bridge_rules([callee(cwes=("CWE-89",))], [TAINT]) == []
    assert bridge_rules([], [TAINT]) == []


def test_member_call_operator_follows_the_language():
    php = TaintRule("php.x.r", ["php"], {"CWE-78"}, TAINT.spec)
    mixed = TaintRule("m.r", ["python", "php", "c"], {"CWE-78"}, TAINT.spec)
    [r_php] = bridge_rules([callee()], [php])
    assert {"pattern": "$SGOBJ->$SGF(..., $SGARG, ...)"} in r_php["pattern-sinks"][0]["patterns"][0]["pattern-either"]
    rules = bridge_rules([callee()], [mixed])
    ops = {tuple(r["languages"]): r["pattern-sinks"][0]["patterns"][0]["pattern-either"][1]["pattern"] for r in rules}
    assert ops == {("python",): "$SGOBJ.$SGF(..., $SGARG, ...)", ("php", "c"): "$SGOBJ->$SGF(..., $SGARG, ...)"}


def test_the_most_evidenced_names_survive_the_name_cap():
    callees = [callee("rare_one", n_evidence=1), callee("busy_one", n_evidence=5), callee("mid_one", n_evidence=3)]
    [r] = bridge_rules(callees, [TAINT], max_names=2)
    assert r["pattern-sinks"][0]["patterns"][1]["metavariable-regex"]["regex"] == "^(?:busy_one|mid_one)$"


def test_bridge_rule_ids_are_deterministic_and_distinct_per_rule():
    other = TaintRule("python.other.rule", ["python"], {"CWE-78"}, copy.deepcopy(TAINT.spec))
    a = bridge_rules([callee()], [TAINT, other])
    b = bridge_rules([callee()], [TAINT, other])
    assert [r["id"] for r in a] == [r["id"] for r in b] and len({r["id"] for r in a}) == 2


# -------------------------------------------------------------- loading taint rules


def _rule_file(path: Path, **rule) -> Path:
    """Write a one-rule taint rules file at `path`; keyword arguments override keys of the rule."""
    base = {
        "id": "r", "mode": "taint", "languages": ["python"], "severity": "ERROR", "message": "m",
        "metadata": {"cwe": ["CWE-78: x"]}, "pattern-sources": [{"pattern": "src(...)"}],
        "pattern-sinks": [{"pattern": "snk(...)"}],
    }
    base.update(rule)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump({"rules": [base]}))
    return path


def test_load_taint_rules_computes_registry_style_origins(tmp_path):
    root = tmp_path / "pack" / "python"
    _rule_file(root / "flask" / "security" / "x.yaml", id="nested")
    _rule_file(root / "top.yaml", id="direct")
    origins = {r.origin for r in load_taint_rules([root])}
    assert origins == {"python.flask.security.nested", "direct"}  # a file directly in the dir keeps its id


def test_load_taint_rules_skips_what_cannot_be_bridged(tmp_path):
    root = tmp_path / "pack" / "python"
    _rule_file(root / "labels.yaml", id="labels", **{"pattern-sources": [{"pattern": "s(...)", "label": "A"}]})
    _rule_file(root / "requires.yaml", id="requires", **{"pattern-sinks": [{"pattern": "k(...)", "requires": "A"}]})
    _rule_file(root / "nosrc.yaml", id="nosrc", **{"pattern-sources": []})
    _rule_file(root / "generic.yaml", id="generic", languages=["generic"])
    _rule_file(root / "nocwe.yaml", id="nocwe", metadata={"category": "security"})
    _rule_file(root / "ok.yaml", id="ok", languages=["js"])  # alias for javascript
    _rule_file(root / "pattern.test.yaml", id="fixture")
    (root / "broken.yaml").write_text("rules: [unclosed")
    (root / "plain.yaml").write_text(yaml.safe_dump({"rules": [{"id": "p", "languages": ["python"], "pattern": "x", "message": "m", "severity": "INFO"}]}))
    [only] = load_taint_rules([root])
    assert only.origin == "ok" and only.languages == ["javascript"] and only.cwes == {"CWE-78"}


# -------------------------------------------------------------------- joining


def bridge_finding(path="views.py", call_line=8, name="run_ping", cwe=("CWE-78",), arg_same_as_source=False, **kw):
    """A finding from the bridge scan: a flow from a source to the argument of a call of `name`.

    It carries the ``$SGF`` and ``$SGARG`` bindings the stitcher reads. With `arg_same_as_source`
    the argument is the source expression itself, on the call's own line.
    """
    trace = (step("source", path, call_line - 1, "request.args.get"), step("var", path, call_line - 1, "host"), step("sink", path, call_line, "host"))
    if arg_same_as_source:
        trace = (step("source", path, call_line, "request.args.get"), step("sink", path, call_line, "request.args.get"))
    f = make_finding(
        path=path, line=call_line, rule="smartgrep-bridge.x", cwe=cwe, trace=trace, uid=kw.pop("uid", f"b:{path}:{call_line}"),
        scopes=(fn("handler", call_line - 2, call_line, path),), severity=kw.pop("severity", "ERROR"),
    )
    f.bindings = {SGF: (name, Span(path, call_line, 12, call_line, 12 + len(name))), SGARG: ("host", Span(path, call_line, 21))}
    f.metadata = {"smartgrep_origin": "python.flask.security.injection.os-system"}
    return f


def test_a_caller_flow_is_joined_to_the_callee_in_another_file():
    [s] = assemble([bridge_finding()], [callee()])
    assert s.stitched and s.rule_id == "stitched:python.flask.security.injection.os-system"
    assert [(x.kind, x.span.path, x.span.line) for x in s.trace] == [
        ("source", "views.py", 7), ("var", "views.py", 7), ("var", "views.py", 8),
        ("call", "views.py", 8), ("entry", "helpers.py", 5), ("sink", "helpers.py", 6),
    ]
    [edge] = s.edges
    assert (s.trace[edge.call_index].kind, s.trace[edge.entry_index].kind) == ("call", "entry")
    assert (edge.callee, edge.candidates) == ("run_ping", 1)
    assert (s.path, s.span.line) == ("helpers.py", 6) and s.cwe == ("CWE-78",)
    assert s.confidence == "LOW" and s.category == "security"
    assert {sc.path for sc in s.scopes} == {"views.py", "helpers.py"}  # both halves keep their function ranges
    assert "run_ping" in s.message and "audit" in s.message


def test_when_the_argument_is_the_source_expression_it_is_not_listed_twice():
    [s] = assemble([bridge_finding(arg_same_as_source=True)], [callee()])
    assert [x.kind for x in s.trace] == ["source", "call", "entry", "sink"]


def test_a_callee_in_the_callers_own_file_is_left_to_opengrep():
    assert assemble([bridge_finding(path="helpers.py")], [callee(path="helpers.py")]) == []


def test_the_callee_must_share_a_cwe_with_the_flow():
    assert assemble([bridge_finding(cwe=("CWE-89",))], [callee(cwes=("CWE-78",))]) == []
    assert len(assemble([bridge_finding(cwe=("CWE-89", "CWE-78"))], [callee(cwes=("CWE-78",))])) == 1


@pytest.mark.parametrize(
    "bridge, evidence_severity, expected",
    [("INFO", "WARNING", "WARNING"), ("WARNING", "INFO", "WARNING"), ("ERROR", "WARNING", "ERROR"), ("WARNING", "ERROR", "ERROR")],
)
def test_severity_is_the_higher_of_the_two_halves(bridge, evidence_severity, expected):
    [s] = assemble([bridge_finding(severity=bridge)], [callee(severity=evidence_severity)])
    assert s.severity == expected


def test_a_call_that_is_already_a_reported_sink_is_a_duplicate_not_a_new_path():
    stats: dict = {}
    known = known_sinks([make_path_finding(src=("views.py", 7), sink=("views.py", 8))])
    assert assemble([bridge_finding()], [callee()], known=known, stats=stats) == []
    assert stats["already_reported"] == 1
    # a known sink for a different CWE does not hide the flow
    other = known_sinks([make_path_finding(src=("views.py", 7), sink=("views.py", 8), cwe=("CWE-89",))])
    assert len(assemble([bridge_finding()], [callee()], known=other)) == 1


def test_one_name_cannot_flood_the_results():
    flows = [bridge_finding(call_line=10 + i * 4, uid=f"b{i}") for i in range(6)]
    stats: dict = {}
    out = assemble(flows, [callee()], max_per_name=2, stats=stats)
    assert len(out) == 2 and stats["capped_names"] == {"run_ping": 4}


def callee_with_evidence_lines(path, lines, name="run_ping"):
    """A `Callee` in `path` with one piece of evidence on each of `lines`."""
    sc = fn(name, 1, 99, path)
    return Callee(name, path, sc, {"CWE-78"}, [evidence(path=path, fname=name, line=ln, start=1, end=99) for ln in lines])


def test_ambiguity_and_candidate_caps():
    a = callee_with_evidence_lines("a.py", [10, 11, 12])
    b = callee_with_evidence_lines("b.py", [10, 11])
    c = callee_with_evidence_lines("c.py", [10])
    out = assemble([bridge_finding()], [a, b, c], max_candidates=2, max_evidence=2)
    assert len(out) == 4  # 2 candidates x 2 distinct evidence lines each
    assert {s.edges[0].candidates for s in out} == {3}  # the model is told 3 definitions share the name
    assert {s.path for s in out} == {"a.py", "b.py"}  # the best evidenced win


def test_several_rules_flagging_one_line_make_one_stitched_path_not_several():
    c = Callee("run_ping", "helpers.py", fn("run_ping", 5, 9, "helpers.py"), {"CWE-78"},
               [evidence(line=6, rule="audit-a"), evidence(line=6, rule="audit-b"), evidence(line=7, rule="audit-c")])
    out = assemble([bridge_finding()], [c], max_evidence=5)
    assert sorted(s.span.line for s in out) == [6, 7]  # one per distinct line


def test_the_same_join_found_by_several_origin_rules_counts_once_against_the_caps():
    # The real pack has 19 CWE-78 taint rules; each reports the same flow into the same call.
    flows = [bridge_finding(uid=f"b{i}") for i in range(12)]
    for f in flows:
        f.metadata = {"smartgrep_origin": f"rule-{f.uid}"}
    stats: dict = {}
    out = assemble(flows, [callee()], max_per_name=1, max_paths=1, stats=stats)
    assert len(out) == 12 and len({s.rule_id for s in out}) == 12  # every origin rule is kept ...
    assert "capped_names" not in stats and "truncated" not in stats  # ... but it is one call site, one join


def test_the_name_cap_counts_distinct_call_sites():
    flows = [bridge_finding(call_line=10 + i * 4, uid=f"b{i}") for i in range(3)]
    stats: dict = {}
    assemble(flows + [bridge_finding(call_line=18, uid="dup")], [callee()], max_per_name=2, stats=stats)
    assert stats["capped_names"] == {"run_ping": 1}  # the third distinct site; the duplicate of a kept site is not counted


def test_total_path_cap_is_reported():
    stats: dict = {}
    flows = [bridge_finding(call_line=10 + i * 4, uid=f"b{i}", name="run_ping") for i in range(4)]
    out = assemble(flows, [callee()], max_paths=2, max_per_name=99, stats=stats)
    assert len(out) == 2 and stats["truncated"] is True


def test_assembly_is_deterministic_whatever_order_the_flows_arrive_in():
    flows = [bridge_finding(call_line=10 + i * 4, uid=f"b{i}") for i in range(3)]
    forward = [s.uid for s in assemble(flows, [callee()])]
    backward = [s.uid for s in assemble(list(reversed(flows)), [callee()])]
    assert forward == backward


# ------------------------------------------- offline, from the real saved scans


def _pairs(findings):
    """``(call site, callee location, callee name)`` for each stitched finding."""
    out = set()
    for f in findings:
        call = next(s for s in f.trace if s.kind == "call")
        out.add((f"{call.span.path}:{call.span.line}", f"{f.path}:{f.span.line}", f.edges[0].callee))
    return out


def test_stitching_the_saved_real_scans_finds_the_three_cross_file_calls(stitch_scan, stitch_bridge, tmp_path):
    scan = parse_results(stitch_scan)
    result = stitch(scan, target=STITCH, rule_dirs=[], out_dir=tmp_path, binary="", saved_bridge=stitch_bridge)
    assert result.info == {
        "callees": 2, "bridge_rules": 0, "bridge_flows": 3, "bridge_errors": 0, "stitched_paths": 3,
    }
    assert _pairs(result.findings) == {
        ("views.py:8", "helpers.py:6", "run_ping"),
        ("views.py:13", "helpers.py:12", "run_ping_safe"),
        ("views_collision.py:7", "helpers.py:6", "run_ping"),  # the same-name collision: a join the model must reject
    }
    assert not any("views_const" in s.span.path for f in result.findings for s in f.trace)  # constant argument: no taint


def test_with_no_callees_there_is_nothing_to_stitch(saved_scan, tmp_path):
    result = stitch(parse_results(saved_scan), target=PYCMDI, rule_dirs=[], out_dir=tmp_path, binary="")
    assert result.findings == [] and result.info["callees"] == 2 and result.info["bridge_rules"] == 0


# --------------------------------------------------------- real opengrep (integration)


@pytest.mark.opengrep
def test_bridge_rules_validate_and_a_broken_one_is_pruned_not_fatal(tmp_path):
    good = bridge_rules([callee()], [TAINT])[0]
    bad = copy.deepcopy(good)
    bad["id"] = "smartgrep-bridge.broken"
    del bad["pattern-sinks"]
    logs: list[str] = []
    kept = validate_rules([good, bad], tmp_path / "rules.yaml", find_opengrep(), logs.append)
    assert [r["id"] for r in kept] == [good["id"]]
    assert any("dropped 1 bridge rule" in m for m in logs)
    assert validate_rules([bad], tmp_path / "rules.yaml", find_opengrep(), logs.append) == []


@pytest.mark.opengrep
def test_end_to_end_stitching_on_the_fixtures_matches_the_saved_scans(stitch_scan, stitch_bridge, tmp_path):
    staged = stage_rules([STITCH / "rule.yaml"], tmp_path / "staged", key="t")
    raw = run_opengrep(STITCH, staged)
    scan = parse_results(raw)
    result = stitch(scan, target=STITCH, rule_dirs=[STITCH / "rule.yaml"], out_dir=tmp_path, binary=find_opengrep())
    assert result.info["bridge_rules"] == 1 and result.info["stitched_paths"] == 3
    assert _pairs(result.findings) == _pairs(
        stitch(parse_results(stitch_scan), target=STITCH, rule_dirs=[], out_dir=tmp_path, binary="", saved_bridge=stitch_bridge).findings
    )
    written = yaml.safe_load((tmp_path / "bridge-rules.yaml").read_text())["rules"]
    assert len(written) == 1 and written[0]["pattern-sources"] == [{"pattern": "request.args.get(...)"}]
    assert (tmp_path / "opengrep-bridge.json").exists()


@pytest.mark.opengrep
def test_flows_into_calls_that_ordinary_analysis_already_reports_are_not_stitched(tmp_path):
    staged = stage_rules([PYCMDI / "rule.yaml"], tmp_path / "staged", key="t")
    scan = parse_results(run_opengrep(PYCMDI, staged))
    result = stitch(scan, target=PYCMDI, rule_dirs=[PYCMDI / "rule.yaml"], out_dir=tmp_path, binary=find_opengrep())
    # `run` is a callee, so the bridge also matches subprocess.run(...) in other files. Those
    # calls are sinks scan 1 already reported as plain taint paths.
    assert result.info["callees"] == 2 and result.info["bridge_flows"] >= 3
    assert result.info["already_reported"] >= 3
    assert result.findings == []
