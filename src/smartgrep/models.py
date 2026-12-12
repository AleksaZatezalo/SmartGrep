"""Plain data types shared across the pipeline."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Any, Literal

SEVERITY_RANK = {"ERROR": 3, "WARNING": 2, "INFO": 1}
CONFIDENCE_RANK = {"HIGH": 3, "MEDIUM": 2, "LOW": 1}

# source/var/sink come straight from opengrep. call and entry exist only on stitched paths:
# the call site in the caller, and the callee's function definition on the other side of a
# call edge.
StepKind = Literal["source", "var", "call", "entry", "sink"]


@dataclass(frozen=True)
class Span:
    path: str
    line: int
    col: int = 0
    end_line: int = 0
    end_col: int = 0

    @property
    def last_line(self) -> int:
        return max(self.line, self.end_line)


@dataclass(frozen=True)
class Step:
    """One hop of a taint path, in data-flow order."""

    kind: StepKind
    span: Span
    text: str


@dataclass(frozen=True)
class Scope:
    """Syntactic scope (function or class) enclosing a match, as reported by opengrep."""

    kind: str
    name: str
    start_line: int
    end_line: int
    path: str = ""


@dataclass(frozen=True)
class Edge:
    """A call edge joining two separately analysed halves of a stitched path.

    The join is made by function name only, which is why every edge is put to the model as
    three questions: does the call resolve to this callee, can it run, is taint preserved.
    """

    call_index: int  # index into the path's steps of the call-site step
    entry_index: int  # index of the callee's entry step
    callee: str  # function name matched at the call site
    candidates: int = 1  # flagged definitions sharing this name (more than 1 = ambiguous)


@dataclass
class Finding:
    uid: str
    rule_id: str
    message: str
    severity: str
    span: Span
    matched: str = ""
    category: str | None = None
    cwe: tuple[str, ...] = ()
    confidence: str | None = None
    subcategory: tuple[str, ...] = ()
    scopes: tuple[Scope, ...] = ()
    trace: tuple[Step, ...] = ()
    stitched: bool = False
    edges: tuple[Edge, ...] = ()
    bindings: dict[str, tuple[str, Span]] = field(default_factory=dict)
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def path(self) -> str:
        return self.span.path

    @property
    def severity_rank(self) -> int:
        return SEVERITY_RANK.get(self.severity.upper(), 0)

    @property
    def confidence_rank(self) -> int:
        return CONFIDENCE_RANK.get((self.confidence or "").upper(), 0)


@dataclass
class EdgeAssessment:
    edge: int  # 1-based, as numbered in the prompt
    resolves_to_callee: str  # yes | no | unsure
    call_site_reachable: str
    taint_preserved: str
    note: str = ""


@dataclass
class Assessment:
    verdict: str  # true_positive | false_positive | uncertain
    confidence: str  # high | medium | low
    explanation: str
    source_is_false_positive: bool = False
    sink_is_false_positive: bool = False
    neutralized_at_step: int = 0  # 0 = the value reaches the sink intact
    edges: list[EdgeAssessment] = field(default_factory=list)
    origin: str = "llm"  # llm | cache | propagated
    model: str | None = None


@dataclass
class Site:
    """The unit that gets a verdict: one taint path, or one location flagged without a path.

    A *path* site is a TaintPath: findings that share source, sink and call edges are one
    path however many rules reported it, and pattern-only findings on its sink ride along
    as corroboration. A *pattern* site groups overlapping findings for the same CWE that
    have no taint path.
    """

    path: str  # location the report points at: the sink
    line: int
    end_line: int
    cwe: str | None
    findings: list[Finding]
    status: str = "pending"  # pending | prefiltered | triaged | not_triaged | error
    reason: str | None = None
    assessment: Assessment | None = None
    prompt: str | None = None
    id: str = field(init=False)

    def __post_init__(self) -> None:
        uids = "|".join(sorted(f.uid for f in self.findings))
        self.id = hashlib.sha1(uids.encode()).hexdigest()[:12]

    # -- the path, if there is one -------------------------------------------------

    @property
    def path_finding(self) -> Finding | None:
        """The finding whose trace represents this site (the most detailed one)."""
        traced = [f for f in self.findings if f.trace]
        return max(traced, key=lambda f: len(f.trace)) if traced else None

    @property
    def kind(self) -> str:
        return "path" if self.path_finding else "pattern"

    @property
    def steps(self) -> tuple[Step, ...]:
        f = self.path_finding
        return f.trace if f else ()

    @property
    def stitched(self) -> bool:
        f = self.path_finding
        return bool(f and f.stitched)

    @property
    def edges(self) -> tuple[Edge, ...]:
        f = self.path_finding
        return f.edges if f else ()

    @property
    def has_pattern_findings(self) -> bool:
        return any(not f.trace for f in self.findings)

    def source_keys(self) -> set[tuple[str, int, int]]:
        """Location of the taint source feeding this path (empty for pattern sites)."""
        first = next((s for s in self.steps if s.kind == "source"), None)
        return {(first.span.path, first.span.line, first.span.col)} if first else set()

    # -- ranking -------------------------------------------------------------------

    @property
    def severity(self) -> str:
        return max(self.findings, key=lambda f: f.severity_rank).severity

    @property
    def severity_rank(self) -> int:
        return max(f.severity_rank for f in self.findings)

    @property
    def confidence_rank(self) -> int:
        return max(f.confidence_rank for f in self.findings)

    def sort_key(self) -> tuple:
        # Severity first; paths before bare patterns; stitched (noisier joins) after
        # same-engine paths.
        return (
            -self.severity_rank,
            0 if self.kind == "path" else 1,
            1 if self.stitched else 0,
            -self.confidence_rank,
            self.path,
            self.line,
        )
