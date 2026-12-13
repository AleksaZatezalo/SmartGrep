"""Deterministic filtering and grouping before anything is sent to the LLM (IRIS stage 7).

Two kinds of reduction happen here, and they are reported differently:

* Scope filters (`--category`, `--min-severity`) are choices about what to look at. Dropped
  findings are only counted.
* The path heuristic marks findings in test/vendored/minified files as ``prefiltered``.
  They are kept, with the reason, so nothing disappears silently.
"""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from typing import Iterable

from .models import SEVERITY_RANK, Finding, Site

# Directory names that mark test code, compared case-insensitively against each directory of a path.
_TEST_DIRS = {"test", "tests", "__tests__", "spec", "specs", "testdata", "test_data", "fixtures", "e2e"}
# Directory names that mark third-party or generated code: dependencies, build output, virtualenvs.
_VENDOR_DIRS = {
    "node_modules", "vendor", "third_party", "third-party", "bower_components",
    "dist", "build", "__pycache__", ".venv", "venv", "site-packages",
}
# Test files by naming convention, matched against the file name only: test_*.py, *_test.go/py/rb/ex(s),
# *.test.* and *.spec.* for JS/TS, *Test(s).java/kt/cs/scala/swift, and *_spec.rb.
_TEST_FILE_RE = re.compile(
    r"(^test_[^/]*\.py$)"
    r"|(_test\.(go|py|rb|exs?)$)"
    r"|(\.(test|spec)\.[cm]?[jt]sx?$)"
    r"|(Tests?\.(java|kt|cs|scala|swift)$)"
    r"|(_spec\.rb$)"
)
_MINIFIED_RE = re.compile(r"\.min\.(js|css)$")


def path_reason(path: str) -> str | None:
    """Why `path` should not be triaged (test, vendored or generated, minified), or None.

    The directories are checked first, outermost first, then the file name. A file is never
    matched against the directory lists, so a file that is itself called ``build`` is not skipped.
    """
    parts = path.split("/")
    for part in parts[:-1]:
        low = part.lower()
        if low in _TEST_DIRS:
            return f"test path ({part}/)"
        if low in _VENDOR_DIRS:
            return f"vendored or generated path ({part}/)"
    name = parts[-1]
    if _TEST_FILE_RE.search(name):
        return "test file"
    if _MINIFIED_RE.search(name):
        return "minified file"
    return None


def _group_key(f: Finding) -> str:
    """How pattern-only findings are bucketed: by their first CWE, or by rule when they have none."""
    return f.cwe[0] if f.cwe else f"rule:{f.rule_id}"


def _path_key(f: Finding) -> tuple:
    """Identity of a taint path: its endpoints and call edges, not its intermediate steps."""
    src = next((s for s in f.trace if s.kind == "source"), f.trace[0])
    snk = next((s for s in reversed(f.trace) if s.kind == "sink"), f.trace[-1])
    edges = tuple(
        (e.callee, f.trace[e.entry_index].span.path, f.trace[e.entry_index].span.line) for e in f.edges
    )
    # By line, not column: rules that flag the same statement report slightly different spans.
    return ((src.span.path, src.span.line), (snk.span.path, snk.span.line), edges)


def _overlaps(a_first: int, a_last: int, b_first: int, b_last: int) -> bool:
    """Do two inclusive line ranges share at least one line?"""
    return a_first <= b_last and b_first <= a_last


def group_sites(findings: Iterable[Finding]) -> list[Site]:
    """Turn findings into the units that get a verdict.

    * Taint findings become *path* sites: those with the same source, sink and call edges are
      one TaintPath however many rules reported it.
    * A pattern-only finding on the sink of an ordinary (not stitched) path, for the same CWE,
      rides along on that path as corroboration instead of being triaged twice. Stitched
      paths do not absorb the callee's own finding: it keeps its own verdict.
    * Remaining pattern-only findings are grouped when they overlap in the same file for the
      same CWE (real packs fire several overlapping rules on one statement).
    """
    traced = [f for f in findings if f.trace]
    plain = [f for f in findings if not f.trace]

    # 1. Taint findings: one site per distinct path.
    by_path: dict[tuple, list[Finding]] = defaultdict(list)
    for f in traced:
        by_path[_path_key(f)].append(f)
    path_sites: list[Site] = []
    for group in by_path.values():
        # Longest trace first: it is the most detailed, so it represents the site (`Site.path_finding`).
        group.sort(key=lambda f: (-len(f.trace), f.rule_id))
        sink = next((s for s in reversed(group[0].trace) if s.kind == "sink"), group[0].trace[-1])
        cwe = next((c for f in group for c in f.cwe), None)
        path_sites.append(
            Site(sink.span.path, sink.span.line, sink.span.last_line, cwe, list(group))
        )
    path_sites.sort(key=lambda s: (s.path, s.line, s.id))

    # 2. Pattern-only findings on an ordinary path's sink join that path instead of standing alone.
    leftovers: list[Finding] = []
    for p in sorted(plain, key=lambda f: (f.path, f.span.line, f.rule_id)):
        host = next(
            (
                s for s in path_sites
                if not s.stitched and s.path == p.path and p.cwe and s.cwe in p.cwe
                and _overlaps(s.line, s.end_line, p.span.line, p.span.last_line)
            ),
            None,
        )
        if host is not None:
            host.findings.append(p)
        else:
            leftovers.append(p)

    # 3. The rest become pattern sites. Within a file and CWE, sweep the findings in line order and
    # start a new site whenever one begins after the last line of the group collected so far.
    buckets: dict[tuple[str, str], list[Finding]] = defaultdict(list)
    for f in leftovers:
        buckets[(f.path, _group_key(f))].append(f)
    pattern_sites: list[Site] = []
    for (path, key), group in buckets.items():
        group.sort(key=lambda f: (f.span.line, f.span.col))
        current = [group[0]]
        end = group[0].span.last_line
        for f in group[1:]:
            if f.span.line <= end:
                current.append(f)
                end = max(end, f.span.last_line)
            else:
                pattern_sites.append(_pattern_site(path, key, current))
                current, end = [f], f.span.last_line
        pattern_sites.append(_pattern_site(path, key, current))

    # Site ids hash the member findings, so rebuild any site that gained corroborating findings.
    return [Site(s.path, s.line, s.end_line, s.cwe, s.findings) for s in path_sites] + pattern_sites


def _pattern_site(path: str, key: str, findings: list[Finding]) -> Site:
    """A pattern `Site` spanning `findings`; `key` is a CWE id, or ``rule:<id>`` for findings with none."""
    cwe = None if key.startswith("rule:") else key
    return Site(
        path=path,
        line=min(f.span.line for f in findings),
        end_line=max(f.span.last_line for f in findings),
        cwe=cwe,
        findings=list(findings),
    )


def scope_drop_reason(
    f: Finding, categories: set[str] | None, min_severity: str | None, cwes: set[str] | None = None
) -> str | None:
    """Why a finding is outside the requested scope ("category", "severity", "cwe"), or None.

    Rules without a category (custom rules, a few upstream ones) are never dropped. When a CWE
    scope is requested, a finding with no CWE is dropped: it is not known to be in the scope.
    """
    if categories is not None and f.category and f.category.lower() not in categories:
        return "category"
    if f.severity_rank < SEVERITY_RANK.get((min_severity or "").upper(), 0):
        return "severity"
    if cwes is not None and not cwes.intersection(f.cwe):
        return "cwe"
    return None


def build_sites(
    findings: list[Finding],
    *,
    categories: set[str] | None = None,
    min_severity: str | None = None,
    cwes: set[str] | None = None,
    prefilter: bool = True,
) -> tuple[list[Site], dict[str, int]]:
    """Apply scope filters, group into sites, mark prefiltered sites, and order by priority.

    `categories=None` keeps every category and `cwes=None` every weakness; `prefilter=False`
    turns the test/vendored path heuristic off. A finding whose ``uid`` was already seen is dropped
    as a duplicate. Returns ``(sites, dropped)`` where `dropped` counts the findings removed, by
    reason (``duplicate``, ``category``, ``severity``, ``cwe``). Sites are ordered by `Site.sort_key`.
    """
    dropped: Counter[str] = Counter()
    kept: list[Finding] = []
    seen: set[str] = set()
    for f in findings:
        if f.uid in seen:
            dropped["duplicate"] += 1
            continue
        seen.add(f.uid)
        reason = scope_drop_reason(f, categories, min_severity, cwes)
        if reason:
            dropped[reason] += 1
            continue
        kept.append(f)

    sites = group_sites(kept)
    if prefilter:
        for site in sites:
            # A path is out of scope if either end is: a test calling a function is not a
            # production route to its sink.
            ends = [site.path] + [s.span.path for s in site.steps[:1]]
            reason = next((r for r in map(path_reason, ends) if r), None)
            if reason:
                site.status, site.reason = "prefiltered", reason
    sites.sort(key=lambda s: s.sort_key())
    return sites, dict(dropped)
