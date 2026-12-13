"""Plain data types shared across the pipeline.

Data moves in one direction. `scanner` parses opengrep's JSON into `Finding`s, `stitch` adds
synthetic cross-file findings, `prefilter` groups findings into `Site`s, and `triage` attaches an
`Assessment` to each site. The reports are rendered from these types alone.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Any, Literal

# Opengrep severities and rule-metadata confidences as sortable numbers. A value that is missing
# or not listed here ranks 0, below every listed one.
SEVERITY_RANK = {"ERROR": 3, "WARNING": 2, "INFO": 1}
CONFIDENCE_RANK = {"HIGH": 3, "MEDIUM": 2, "LOW": 1}

# The role of a step in a taint path. Opengrep's own traces contain source, var and sink, and
# also call: a call through which the source or the sink is reached (intra-file taint analysis).
# The stitcher adds a call for the call site in the caller and `entry` for the callee's function
# definition on the other side of the call edge, so `entry` exists only on stitched paths.
StepKind = Literal["source", "var", "call", "entry", "sink"]


@dataclass(frozen=True)
class Span:
    """A region of a source file as opengrep reports it: 1-based lines and columns, `end_col` exclusive.

    `path` is relative to the scan root and uses forward slashes. `col`, `end_line` and `end_col`
    are 0 when unknown (a span built from a line number alone), so use `last_line`, not
    `end_line`, to find where a span stops.
    """

    path: str
    line: int
    col: int = 0
    end_line: int = 0
    end_col: int = 0

    @property
    def last_line(self) -> int:
        """The last line the span covers: `end_line`, or `line` when the end is unknown."""
        return max(self.line, self.end_line)


@dataclass(frozen=True)
class Step:
    """One hop of a taint path, in data-flow order.

    `text` is the code at that hop as opengrep reports it: the matched expression for a source or
    a sink, the variable name for ``var``, the function name for ``call`` and ``entry``.
    """

    kind: StepKind
    span: Span
    text: str


@dataclass(frozen=True)
class Scope:
    """Syntactic scope (function or class) enclosing a match, as reported by opengrep.

    Opengrep reports only the scopes that contain a finding, so a list of scopes says where those
    functions start and end, not what else is in the file. `path` is the file the scope is in; ""
    means it was not recorded and the scope is taken to belong to whichever file is being read.
    """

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
    """One result from opengrep, or one stitched path that `stitch` built from two of them.

    A finding with a `trace` is a taint-mode result: the trace is the data-flow path from source
    to sink, and `span` is the sink. Without a trace it is a pattern match at `span`.
    """

    uid: str  # opengrep's fingerprint, or a hash of rule, span and text when it has none
    rule_id: str  # registry-style rule id; ``stitched:<origin rule id>`` for a stitched path
    message: str  # the rule's message with whitespace collapsed
    severity: str  # ERROR | WARNING | INFO
    span: Span
    matched: str = ""  # the matched source text; empty when the engine withholds it
    category: str | None = None  # rule metadata, e.g. "security"
    cwe: tuple[str, ...] = ()  # normalized ids such as ``CWE-78``
    confidence: str | None = None  # HIGH | MEDIUM | LOW, from rule metadata
    subcategory: tuple[str, ...] = ()  # rule metadata, e.g. ("audit",) or ("vuln",)
    scopes: tuple[Scope, ...] = ()  # the functions and classes enclosing the match
    trace: tuple[Step, ...] = ()
    stitched: bool = False
    edges: tuple[Edge, ...] = ()  # call edges of a stitched path; empty otherwise
    bindings: dict[str, tuple[str, Span]] = field(default_factory=dict)  # metavariable -> (text, location)
    metadata: dict[str, Any] = field(default_factory=dict)  # the rule's metadata, as written

    @property
    def path(self) -> str:
        """The file the finding is in (that of `span`)."""
        return self.span.path

    @property
    def severity_rank(self) -> int:
        """`severity` as a number for sorting; 0 if it is not a known severity."""
        return SEVERITY_RANK.get(self.severity.upper(), 0)

    @property
    def confidence_rank(self) -> int:
        """`confidence` as a number for sorting; 0 if it is missing or unknown."""
        return CONFIDENCE_RANK.get((self.confidence or "").upper(), 0)


@dataclass
class EdgeAssessment:
    """The model's answers about one call edge of a stitched path: each is yes, no or unsure."""

    edge: int  # 1-based, as numbered in the prompt: the position in `Site.edges` plus one
    resolves_to_callee: str  # yes | no | unsure
    call_site_reachable: str
    taint_preserved: str
    note: str = ""


@dataclass
class Assessment:
    """A verdict on a site: the model's reply, or a rejection propagated from another site.

    `neutralized_at_step` uses the numbering of the prompt, not an index into `Site.steps`: the
    prompt merges steps that share a line, so its numbers run lower than the raw step list.
    `origin` says where the verdict came from: ``llm`` (a fresh API call in this run), ``cache``
    (replayed from the on-disk response cache) or ``propagated`` (rejected without a call because
    another path from the same source was judged not attacker-controlled).
    """

    verdict: str  # true_positive | false_positive | uncertain
    confidence: str  # high | medium | low
    explanation: str
    source_is_false_positive: bool = False  # the model judged the taint source not attacker-controlled
    sink_is_false_positive: bool = False  # the model judged the flagged operation harmless here
    neutralized_at_step: int = 0  # 0 = the value reaches the sink intact
    edges: list[EdgeAssessment] = field(default_factory=list)
    origin: str = "llm"  # llm | cache | propagated
    model: str | None = None  # None when propagated: no model produced it


@dataclass
class Site:
    """The unit that gets a verdict: one taint path, or one location flagged without a path.

    A *path* site is a TaintPath: findings that share source, sink and call edges are one
    path however many rules reported it, and pattern-only findings on its sink ride along
    as corroboration. A *pattern* site groups overlapping findings for the same CWE that
    have no taint path.

    `status` is where the site is in its life: ``pending`` (has a prompt, waits for the model),
    ``prefiltered`` (skipped by the path heuristic), ``triaged`` (has an `assessment`),
    ``not_triaged`` (left out on purpose or aborted: a dry run, ``--max-sites``, a fatal API
    error) or ``error`` (the call failed). `reason` explains every status except ``triaged``.
    """

    path: str  # location the report points at: the sink
    line: int
    end_line: int
    cwe: str | None
    findings: list[Finding]
    status: str = "pending"  # pending | prefiltered | triaged | not_triaged | error
    reason: str | None = None
    assessment: Assessment | None = None
    prompt: str | None = None  # the user message sent to the model; set on pending sites
    id: str = field(init=False)  # names triage/<id>.json; derived from the findings, see __post_init__

    def __post_init__(self) -> None:
        """Derive `id`: 12 hex digits of a SHA-1 over the member findings' uids.

        The id is computed once, so a site that gains findings afterwards must be rebuilt to get
        a fresh one (see `prefilter.group_sites`).
        """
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
        """``"path"`` if the site has a taint trace, otherwise ``"pattern"``."""
        return "path" if self.path_finding else "pattern"

    @property
    def steps(self) -> tuple[Step, ...]:
        """The path's steps in data-flow order; empty for a pattern site."""
        f = self.path_finding
        return f.trace if f else ()

    @property
    def stitched(self) -> bool:
        """True if the path was assembled across files by the stitcher."""
        f = self.path_finding
        return bool(f and f.stitched)

    @property
    def edges(self) -> tuple[Edge, ...]:
        """The call edges of a stitched path; empty otherwise."""
        f = self.path_finding
        return f.edges if f else ()

    @property
    def has_pattern_findings(self) -> bool:
        """True if some member finding has no trace (a pattern finding riding along on a path)."""
        return any(not f.trace for f in self.findings)

    def source_keys(self) -> set[tuple[str, int, int]]:
        """Location of the taint source feeding this path (empty for pattern sites).

        The set holds at most one ``(path, line, col)``. Triage uses it to recognize paths fed by
        a source that was already judged not attacker-controlled.
        """
        first = next((s for s in self.steps if s.kind == "source"), None)
        return {(first.span.path, first.span.line, first.span.col)} if first else set()

    # -- ranking -------------------------------------------------------------------

    @property
    def severity(self) -> str:
        """The highest severity among the member findings."""
        return max(self.findings, key=lambda f: f.severity_rank).severity

    @property
    def severity_rank(self) -> int:
        """`severity` as a number for sorting."""
        return max(f.severity_rank for f in self.findings)

    @property
    def confidence_rank(self) -> int:
        """The highest rule confidence among the member findings, as a number."""
        return max(f.confidence_rank for f in self.findings)

    def sort_key(self) -> tuple:
        """Orders sites for triage (what `--max-sites` keeps first) and for the report.

        Severity first; paths before bare patterns; stitched (noisier joins) after same-engine
        paths; then rule confidence, and finally location so the order is stable.
        """
        return (
            -self.severity_rank,
            0 if self.kind == "path" else 1,
            1 if self.stitched else 0,
            -self.confidence_rank,
            self.path,
            self.line,
        )
