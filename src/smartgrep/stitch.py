"""Join taint paths across files: the part of IRIS that CodeQL's global data flow does natively.

Opengrep's open-source engine follows taint through the functions of one file but never across
files (see ``test_cross_file_taint_is_a_known_blind_spot``). Stitching recovers the common
one-call-edge case in four steps:

1. Callees. A function that contains a flagged operation but gets its data from elsewhere: its
   findings have no taint path, or the path starts outside the function.
2. Bridge rules. For every taint rule of the rule pack whose CWE matches, keep its sources,
   propagators and sanitizers and replace its sinks with "a call to one of the callee names,
   with the tainted value as an argument". The pack's own source knowledge is reused.
3. One more opengrep run with the bridge rules finds source -> call-site flows in the caller.
4. Join each of those to the callee definitions of that name in other files.

The join is by function name, so stitched paths over-approximate. That is by design (IRIS also
leans on over-approximation plus a contextual filter); triage puts every edge to the model.
"""

from __future__ import annotations

import copy
import hashlib
import json
import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable, Sequence

import yaml

from .models import Edge, Finding, Scope, Span, Step
from .prefilter import path_reason
from .scanner import parse_results, run_opengrep, scan_errors

try:  # libyaml is ~10x faster and the pack has ~1,900 files
    _YamlLoader = yaml.CSafeLoader
except AttributeError:  # pragma: no cover
    _YamlLoader = yaml.SafeLoader

# Spellings of a language in rule files that stand for one of the names in STITCH_LANGUAGES.
_ALIASES = {"js": "javascript", "ts": "typescript", "golang": "go", "c#": "csharp", "kt": "kotlin"}
# Languages whose call and member-call sink patterns were checked to validate and match with
# opengrep (python, javascript, typescript, java, kotlin, scala, go, ruby, php, csharp, rust,
# swift, c). Anything else is skipped rather than guessed at.
STITCH_LANGUAGES = {
    "python", "javascript", "typescript", "java", "kotlin", "scala", "go", "ruby", "php",
    "csharp", "rust", "swift", "c",
}
_MEMBER_OP = {"php": "->", "c": "->"}  # everything else calls methods with "."
# Constructor names. A flagged constructor is looked up under its class name, because callers
# write ``Foo(...)`` or ``new Foo(...)`` and never ``__init__``.
_CTOR_NAMES = {"__init__", "constructor", "__construct", "initialize", "<init>"}

# Metavariables of the bridge sinks: the function being called, the tainted argument, and the
# receiver object of a method call.
SGF, SGARG, SGOBJ = "$SGF", "$SGARG", "$SGOBJ"


@dataclass
class Callee:
    """A function that contains a flagged operation and gets its data from a caller (`collect_callees`)."""

    name: str  # the name callers use: a constructor is named after its class
    path: str
    scope: Scope  # where the function is in `path`
    cwes: set[str] = field(default_factory=set)  # the weaknesses flagged inside it
    evidence: list[Finding] = field(default_factory=list)  # the findings inside it


@dataclass
class TaintRule:
    """A plain taint-mode rule of the pack, kept so that bridge rules can be derived from it."""

    origin: str  # registry-style id, e.g. python.flask.security.injection.subprocess-injection
    languages: list[str]  # aliases resolved, restricted to STITCH_LANGUAGES
    cwes: set[str]
    spec: dict[str, Any]  # the rule as parsed from its YAML file


@dataclass
class StitchResult:
    """What `stitch` produced: the stitched findings, counters for the report, and the bridge scan."""

    findings: list[Finding] = field(default_factory=list)
    info: dict[str, Any] = field(default_factory=dict)  # counters; see `stitch`
    raw: dict[str, Any] | None = None  # the bridge scan's JSON; None if no bridge scan was run


# ---------------------------------------------------------------------------- callees


def _innermost(f: Finding, kind: str) -> Scope | None:
    """The smallest scope of `kind` ("function" or "class") in the finding's own file that contains it."""
    best: Scope | None = None
    for sc in f.scopes:
        if sc.kind == kind and sc.path in ("", f.path) and sc.start_line <= f.span.line and f.span.last_line <= sc.end_line:
            if best is None or (sc.end_line - sc.start_line) < (best.end_line - best.start_line):
                best = sc
    return best


def collect_callees(findings: Iterable[Finding], *, min_name_len: int = 3) -> list[Callee]:
    """Functions that contain a flagged operation and need their data from a caller.

    A finding makes its function a callee when it has a CWE, is not stitched and is not in a test
    or vendored file, and either has no taint path or has one that starts outside the function.
    Names shorter than `min_name_len` are skipped: they would match calls all over the code. The
    result is sorted by file and line.
    """
    callees: dict[tuple[str, str, int], Callee] = {}
    for f in findings:
        if f.stitched or not f.cwe or path_reason(f.path):
            continue
        fn = _innermost(f, "function")
        if fn is None:
            continue
        name = fn.name
        if name in _CTOR_NAMES:
            cls = _innermost(f, "class")
            name = cls.name if cls else ""
        if len(name) < min_name_len:
            continue
        if f.trace:
            src = next((s for s in f.trace if s.kind == "source"), None)
            # A path whose source is inside this very function is self-contained: nothing
            # a caller passes in is involved. The exception is a parameter, which is data from
            # the caller: some rules (detect-child-process, node-mysql-sqli) take function
            # parameters as their sources, and such a source sits on the line the function opens on.
            if (
                src and src.span.path == f.path and fn.start_line <= src.span.line <= fn.end_line
                and src.span.line != fn.start_line
            ):
                continue
        c = callees.setdefault((f.path, name, fn.start_line), Callee(name, f.path, fn))
        c.cwes.update(f.cwe)
        c.evidence.append(f)
    return sorted(callees.values(), key=lambda c: (c.path, c.scope.start_line))


# ----------------------------------------------------------------------- bridge rules


def load_taint_rules(rule_dirs: Sequence[Path]) -> list[TaintRule]:
    """Plain taint-mode rules (no taint labels) from the given rule directories.

    Only rules that can be turned into a bridge rule are returned: ``mode: taint`` with sources and
    sinks, no ``label`` or ``requires`` (taint labels make a sink depend on which label reached it),
    a CWE, an id, and a language in `STITCH_LANGUAGES`. Test fixtures and files that cannot be read
    or parsed are skipped.
    """
    out: list[TaintRule] = []
    for root in rule_dirs:
        files = [root] if root.is_file() else sorted(root.rglob("*.y*ml"))
        for path in files:
            if ".test." in path.name or path.suffix not in (".yaml", ".yml"):
                continue
            try:
                text = path.read_text(encoding="utf-8")
            except OSError:
                continue
            # Cheap test first: parsing every YAML file of the pack is the slow part.
            if not re.search(r"mode:\s*taint", text):
                continue
            try:
                doc = yaml.load(text, Loader=_YamlLoader)  # noqa: S506 - safe loader
            except yaml.YAMLError:
                continue
            # opengrep prefixes the id with the directory path only for rules in nested
            # subdirectories of the config dir; a file directly inside keeps its plain id.
            nested = root.is_dir() and path.parent != root
            rel_dir = ".".join(path.relative_to(root.parent).parent.parts) if nested else ""
            for r in (doc or {}).get("rules", []) if isinstance(doc, dict) else []:
                if not isinstance(r, dict) or r.get("mode") != "taint":
                    continue
                sources, sinks = r.get("pattern-sources") or [], r.get("pattern-sinks") or []
                if not sources or not sinks:
                    continue
                if any(isinstance(s, dict) and "label" in s for s in sources) or any(
                    isinstance(s, dict) and "requires" in s for s in sinks
                ):
                    continue
                langs = [_ALIASES.get(str(x).lower(), str(x).lower()) for x in r.get("languages") or []]
                langs = [x for x in langs if x in STITCH_LANGUAGES]
                cwes = _cwes((r.get("metadata") or {}).get("cwe"))
                if not langs or not cwes or not r.get("id"):
                    continue
                origin = f"{rel_dir}.{r['id']}" if rel_dir else str(r["id"])
                out.append(TaintRule(origin, langs, cwes, r))
    return out


def _cwes(raw: Any) -> set[str]:
    """CWE ids in a rule's ``cwe`` metadata as a set (`scanner.extract_cwes` is the ordered version)."""
    items = raw if isinstance(raw, (list, tuple)) else [raw]
    return {f"CWE-{int(n)}" for item in items for n in re.findall(r"CWE-(\d+)", str(item or ""), re.I)}


def bridge_rules(callees: Sequence[Callee], rules: Sequence[TaintRule], *, max_names: int = 150) -> list[dict[str, Any]]:
    """One derived rule per (taint rule, member-call operator) that has callees of its CWE.

    A bridge rule keeps the origin rule's sources, propagators and sanitizers and replaces its
    sinks with a call to one of the callee names, as ``$SGF(..., $SGARG, ...)`` or
    ``$SGOBJ.$SGF(..., $SGARG, ...)``, where ``$SGF`` is limited to those names by a regular
    expression. Languages are split by how they call methods (`_MEMBER_OP`) because the sink
    pattern spells the operator out. At most `max_names` names are used, the ones with the most
    evidence, to keep the expression a sensible size.
    """
    derived: list[dict[str, Any]] = []
    for rule in rules:
        relevant = [c for c in callees if c.cwes & rule.cwes]
        if not relevant:
            continue
        counts: dict[str, int] = {}
        for c in relevant:
            counts[c.name] = counts.get(c.name, 0) + len(c.evidence)
        names = [n for n, _ in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))][:max_names]
        regex = "^(?:" + "|".join(re.escape(n) for n in sorted(names)) + ")$"

        by_op: dict[str, list[str]] = {}
        for lang in rule.languages:
            by_op.setdefault(_MEMBER_OP.get(lang, "."), []).append(lang)
        for op, langs in by_op.items():
            spec = rule.spec
            # The sink is a call to one of the callee names, as a plain function or as a method.
            # focus-metavariable narrows the sink to the tainted argument (see `_join`).
            sink = {
                "patterns": [
                    {"pattern-either": [
                        {"pattern": f"{SGF}(..., {SGARG}, ...)"},
                        {"pattern": f"{SGOBJ}{op}{SGF}(..., {SGARG}, ...)"},
                    ]},
                    {"metavariable-regex": {"metavariable": SGF, "regex": regex}},
                    {"focus-metavariable": SGARG},
                ]
            }
            rid = "smartgrep-bridge." + hashlib.sha1(f"{rule.origin}|{op}|{regex}".encode()).hexdigest()[:10]
            d: dict[str, Any] = {
                "id": rid,
                "mode": "taint",
                "languages": langs,
                "severity": spec.get("severity", "WARNING"),
                "message": "SmartGrep bridge: a tainted value is passed to a function that contains a sink of this class",
                "metadata": {
                    "category": "security",
                    "cwe": (spec.get("metadata") or {}).get("cwe"),
                    # Read back by `_join` to name the pack rule a stitched path came from.
                    "smartgrep_origin": rule.origin,
                },
                "pattern-sources": copy.deepcopy(spec["pattern-sources"]),
                "pattern-sinks": [sink],
            }
            for key in ("pattern-propagators", "pattern-sanitizers"):
                if spec.get(key):
                    d[key] = copy.deepcopy(spec[key])
            opts = {k: v for k, v in (spec.get("options") or {}).items() if k != "interfile"}
            if opts:
                d["options"] = opts
            derived.append(d)
    return derived


def write_rules(rules: list[dict[str, Any]], path: Path) -> None:
    """Write `rules` to `path` as an opengrep rules file, creating the directory if needed."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump({"rules": rules}, sort_keys=False, allow_unicode=True, width=1_000_000), encoding="utf-8")


# Opengrep names the offending rule in its validation errors: "... in rule <id>: ...".
_RULE_ERR = re.compile(r"in rule (\S+?):")


def validate_rules(rules: list[dict[str, Any]], path: Path, binary: str, log: Callable[[str], None]) -> list[dict[str, Any]]:
    """Keep only rules opengrep accepts. A rule that fails to parse is dropped, not fatal.

    The rules are written to `path` and checked with ``opengrep scan --validate``. If that fails, the
    rules named in the error output are removed and the check is repeated, up to four rounds. The
    result is [] when nothing valid is left or when the errors cannot be traced to particular rules;
    stitching is then skipped. On success `path` holds exactly the rules returned.
    """
    for _ in range(4):
        if not rules:
            return []
        write_rules(rules, path)
        proc = subprocess.run(
            [binary, "scan", "--validate", "--config", str(path), "--disable-version-check"],
            capture_output=True, text=True, check=False,
        )
        if proc.returncode == 0:
            return rules
        bad = {m.group(1) for m in _RULE_ERR.finditer(proc.stderr + proc.stdout)}
        keep = [r for r in rules if not any(b.endswith(r["id"]) for b in bad)]
        if len(keep) == len(rules):
            log("bridge rules failed validation and could not be pruned; skipping stitching")
            return []
        log(f"dropped {len(rules) - len(keep)} bridge rule(s) that failed validation")
        rules = keep
    return []


# --------------------------------------------------------------------------- joining


def _join(b: Finding, callee: Callee, ev: Finding, candidates: int) -> Finding | None:
    """One stitched finding: the caller's flow `b` continued into `callee` as far as its flagged `ev`.

    `b` is a bridge finding (source to a call of the callee's name). The new trace is its steps
    without the sink, then a ``call`` step at the call site, an ``entry`` step on the first line of
    the callee, and the callee's own flagged operation as the sink. `candidates` is how many
    flagged definitions share the name; it is stored on the `Edge`. Returns None if the bridge
    finding did not bind the called function's name.
    """
    bound = b.bindings.get(SGF)
    if bound is None or not b.trace:
        return None
    name, call_span = bound
    steps = list(b.trace)
    last = steps[-1]
    if last.kind == "sink":
        steps.pop()
        # The bridge's sink is the argument at the call site. Keep it as an ordinary flow
        # step unless it is the very expression the source already marked.
        if not any(s.span == last.span for s in steps):
            steps.append(Step("var", last.span, last.text))
    call_index = len(steps)
    steps.append(Step("call", call_span, name))
    entry = Span(callee.path, callee.scope.start_line, 1, callee.scope.start_line, 1)
    steps.append(Step("entry", entry, callee.scope.name or name))
    entry_index = len(steps) - 1
    steps.append(Step("sink", ev.span, ev.matched.strip() or ev.message))

    origin = str(b.metadata.get("smartgrep_origin") or b.rule_id)
    message = (
        f"Stitched across files by function name: a tainted value reaches the call to {name}() "
        f"({b.path}:{call_span.line}); {name}() contains a flagged operation "
        f"({ev.rule_id}: {ev.message[:200]})"
    )
    # The weaknesses both halves agree on, or the caller's if they share none.
    cwe = tuple(c for c in b.cwe if c in ev.cwe) or b.cwe
    uid = hashlib.sha1(f"{b.uid}|{ev.uid}|{callee.path}:{name}".encode()).hexdigest()
    return Finding(
        uid=uid,
        rule_id=f"stitched:{origin}",
        message=message,
        severity=b.severity if b.severity_rank >= ev.severity_rank else ev.severity,
        span=ev.span,
        matched=ev.matched,
        category="security",
        cwe=cwe,
        confidence="LOW",  # joined by name only: the weakest evidence this tool produces
        scopes=tuple(dict.fromkeys((*b.scopes, *ev.scopes))),
        trace=tuple(steps),
        stitched=True,
        edges=(Edge(call_index, entry_index, name, candidates),),
        metadata={"smartgrep_origin": origin, "evidence_rule": ev.rule_id},
    )


KnownSink = tuple[str, int, int, frozenset[str]]  # path, first line, last line, CWEs


def known_sinks(findings: Iterable[Finding]) -> list[KnownSink]:
    """Sinks that ordinary taint paths already report, as (path, first line, last line, CWEs)."""
    return [(f.path, f.span.line, f.span.last_line, frozenset(f.cwe)) for f in findings if f.trace and not f.stitched]


def _evidence_lines(callee: Callee, limit: int) -> list[Finding]:
    """The callee's evidence, one finding per distinct line, most severe first.

    Several rules usually flag the same call (five did in the probe); one stitched path per line
    is enough, and the rules that agree are listed on it when paths are grouped.
    """
    seen: set[tuple[str, int]] = set()
    out: list[Finding] = []
    for ev in sorted(callee.evidence, key=lambda e: (-e.severity_rank, e.span.line, e.rule_id)):
        key = (ev.path, ev.span.line)
        if key not in seen:
            seen.add(key)
            out.append(ev)
        if len(out) >= limit:
            break
    return out


def assemble(
    bridge_findings: Iterable[Finding],
    callees: Sequence[Callee],
    *,
    known: Sequence[KnownSink] = (),
    max_candidates: int = 3,
    max_evidence: int = 2,
    max_per_name: int = 8,
    max_paths: int = 300,
    stats: dict[str, Any] | None = None,
) -> list[Finding]:
    """Join caller-side flows to callee definitions of the same name in other files.

    A name match alone is weak, so things keep the noise down before the model sees it:

    * A flow whose call site is already a reported sink (``subprocess.run`` is a sink of the very
      rule the bridge came from) is a duplicate, not a new path.
    * No single function name may produce joins at more than ``max_per_name`` distinct call
      sites: generic names such as ``get`` or ``run`` would otherwise match calls all over.
    * ``max_paths`` bounds the number of distinct joins.

    The same join is often found by several pack rules at once. Each origin rule still yields a
    finding (they merge into one path later and are listed on it), but the caps count the join
    once, never once per rule.

    Each call site is joined to at most `max_candidates` definitions of the name (the ones with the
    most evidence first), and each definition contributes at most `max_evidence` flagged lines.
    `known` are the sinks that ordinary paths already report (`known_sinks`). If `stats` is given
    it is filled in: ``already_reported`` (duplicates dropped), ``capped_names`` (name -> call sites
    refused by ``max_per_name``) and ``truncated`` (``max_paths`` was hit).
    """
    stats = stats if stats is not None else {}
    by_name: dict[str, list[Callee]] = {}
    for c in callees:
        by_name.setdefault(c.name, []).append(c)
    call_sites: dict[str, set[tuple[str, int]]] = {}  # name -> call sites that produced a join
    capped: dict[str, set[tuple[str, int]]] = {}  # name -> call sites refused because of max_per_name
    joins: set[tuple] = set()  # the distinct joins so far: call site, callee and evidence line
    out: list[Finding] = []
    for b in sorted(bridge_findings, key=lambda f: (f.path, f.span.line, f.uid)):
        bound = b.bindings.get(SGF)
        if bound is None:
            continue
        name, call_span = bound
        if any(
            p == b.path and lo <= call_span.line <= hi and cw & set(b.cwe) for p, lo, hi, cw in known
        ):
            stats["already_reported"] = stats.get("already_reported", 0) + 1
            continue
        # Candidates are definitions in *other* files (same-file flow is opengrep's job) that
        # were flagged for a weakness the bridge rule is about.
        cands = [c for c in by_name.get(name, []) if c.path != b.path and (c.cwes & set(b.cwe))]
        cands.sort(key=lambda c: (-len(c.evidence), c.path))
        site = (b.path, call_span.line)
        seen = call_sites.setdefault(name, set())
        if cands and site not in seen and len(seen) >= max_per_name:
            capped.setdefault(name, set()).add(site)
            continue
        for c in cands[:max_candidates]:
            for ev in _evidence_lines(c, max_evidence):
                key = (*site, c.path, c.scope.start_line, ev.span.line)
                if key not in joins and len(joins) >= max_paths:
                    stats["truncated"] = True
                    return out
                joined = _join(b, c, ev, len(cands))
                if joined is None:
                    continue
                joins.add(key)
                seen.add(site)
                out.append(joined)
    if capped:
        stats["capped_names"] = {name: len(sites) for name, sites in capped.items()}
    return out


# -------------------------------------------------------------------------- top level


def stitch(
    findings: Sequence[Finding],
    *,
    target: Path,
    rule_dirs: Sequence[Path],
    out_dir: Path,
    binary: str,
    excludes: Iterable[str] = (),
    includes: Iterable[str] = (),
    taint_intrafile: bool = True,
    saved_bridge: dict[str, Any] | None = None,
    log: Callable[[str], None] = lambda _m: None,
) -> StitchResult:
    """Find the taint paths that cross files: callees, bridge rules, the bridge scan, the join.

    `findings` are the first scan's in-scope findings and `rule_dirs` the rules the bridge rules
    are derived from. The bridge rules are written to ``out_dir/bridge-rules.yaml``, validated, and
    run against `target`; the raw output is saved as ``out_dir/opengrep-bridge.json``.

    With `saved_bridge` (the JSON of an earlier bridge scan) nothing is run: the stitched paths are
    assembled again from it, so neither opengrep nor the rules are needed. That is how a saved scan
    is re-read, and how a benchmark tries other settings without scanning again.

    `StitchResult.info` holds counters for the report: ``callees``, ``bridge_rules``,
    ``bridge_flows``, ``bridge_errors``, ``stitched_paths`` and what `assemble` adds to its `stats`.
    """
    info: dict[str, Any] = {"callees": 0, "bridge_rules": 0, "bridge_flows": 0, "stitched_paths": 0}
    callees = collect_callees(findings)
    info["callees"] = len(callees)
    # No callee means no finding needs a caller from another file, so there is nothing to stitch.
    if not callees:
        return StitchResult(info=info)

    if saved_bridge is None:
        taint_rules = load_taint_rules(rule_dirs)
        rules = validate_rules(bridge_rules(callees, taint_rules), out_dir / "bridge-rules.yaml", binary, log)
        info["bridge_rules"] = len(rules)
        if not rules:
            return StitchResult(info=info)
        raw = run_opengrep(
            target, [out_dir / "bridge-rules.yaml"], binary=binary, excludes=excludes, includes=includes,
            taint_intrafile=taint_intrafile,
        )
        (out_dir / "opengrep-bridge.json").write_text(json.dumps(raw), encoding="utf-8")
    else:
        raw = saved_bridge
    bridge = parse_results(raw)
    info["bridge_flows"] = len(bridge)
    info["bridge_errors"] = len(scan_errors(raw))
    stitched = assemble(bridge, callees, known=known_sinks(findings), stats=info)
    info["stitched_paths"] = len(stitched)
    return StitchResult(findings=stitched, info=info, raw=raw)
