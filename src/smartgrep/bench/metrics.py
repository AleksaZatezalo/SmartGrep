"""IRIS's metrics, computed from labelled site records.

Per case (IRIS section 3.6, with "path" read as "site"):

    #VulPath = reported sites that match a vulnerability          Rec  = 1 if #VulPath > 0 else 0
    Prec     = #VulPath / reported sites                          F1   = 2 Prec Rec / (Prec + Rec)

    #Detected = sum of Rec over cases
    AvgFDR    = mean of (1 - Prec) over the cases that reported anything
    AvgF1     = mean of F1 over all cases

IRIS counts every reported site that matches no vulnerability as a false positive, which makes
FDR an upper bound (a real but unlabelled vulnerability counts against the tool). Decoys are
labelled non-vulnerabilities, so sites are split three ways (``tp``, ``decoy``, ``unlabelled``) and
all three counts are kept: a large ``unlabelled`` share means the labels are incomplete.

A *policy* decides which sites count as reported:

    analyzer       every site the analyzer produced (and the prefilter kept): no LLM
    not_dismissed  sites the model did not call false_positive: what a person still reads
    confirmed      only sites the model called true_positive

A site the model never judged (error, over --max-sites) counts as not dismissed, the safe direction.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, fields
from statistics import mean
from typing import Any, Mapping, Sequence

from ..models import Site
from .matching import Match

POLICIES = ("analyzer", "not_dismissed", "confirmed")
POLICY_TITLES = {
    "analyzer": "analyzer alone (no LLM)",
    "not_dismissed": "after triage: everything not dismissed",
    "confirmed": "after triage: confirmed only",
}


@dataclass
class SiteRecord:
    """One reported site flattened to plain values, plus the labels it matched.

    An evaluation stores these, not `Site` objects, so metrics can be computed again and a report
    rendered again without a model call.
    """

    id: str  # `Site.id`
    kind: str  # path | pattern
    stitched: bool
    path: str
    line: int
    cwe: str | None
    severity: str
    status: str  # triaged | prefiltered | not_triaged | error
    verdict: str | None  # None if the model never judged the site
    confidence: str | None
    explanation: str  # the model's, or the reason the site was not judged
    origin: str | None  # llm | cache | propagated
    neutralized_at_step: int
    edges: list[dict[str, Any]]  # the model's answers per call edge
    vulnerabilities: list[str]  # ids of the vulnerabilities the site matched
    decoys: list[str]  # ids of the decoys it matched
    outcome: str  # tp | decoy | unlabelled
    ambiguous: bool  # it matched both a vulnerability and a decoy
    rules: list[str]
    summary: str  # a one-line "source -> sink" for the reports

    def to_dict(self) -> dict[str, Any]:
        """The record as plain JSON-ready values."""
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "SiteRecord":
        """Rebuild a record from `to_dict` output. A missing key raises `KeyError`."""
        return cls(**{f.name: data[f.name] for f in fields(cls)})


def _summary(site: Site) -> str:
    """``source -> sink`` for a path (``(stitched)`` if it crosses files), ``path:line`` for a site without one."""
    if not site.steps:
        return f"{site.path}:{site.line}"
    src = next((s for s in site.steps if s.kind == "source"), site.steps[0])
    snk = next((s for s in reversed(site.steps) if s.kind == "sink"), site.steps[-1])
    text = f"{src.span.path}:{src.span.line} -> {snk.span.path}:{snk.span.line}"
    return text + (" (stitched)" if site.stitched else "")


def record_site(site: Site, match: Match) -> SiteRecord:
    """Flatten `site`, and the labels it matched, into a `SiteRecord`."""
    a = site.assessment
    return SiteRecord(
        id=site.id, kind=site.kind, stitched=site.stitched, path=site.path, line=site.line, cwe=site.cwe,
        severity=site.severity, status=site.status, verdict=a.verdict if a else None,
        confidence=a.confidence if a else None, explanation=(a.explanation if a else site.reason) or "",
        origin=a.origin if a else None, neutralized_at_step=a.neutralized_at_step if a else 0,
        edges=[asdict(e) for e in a.edges] if a else [], vulnerabilities=list(match.vulnerabilities),
        decoys=list(match.decoys), outcome=match.outcome, ambiguous=match.ambiguous,
        rules=sorted({f.rule_id for f in site.findings}), summary=_summary(site),
    )


def is_reported(record: SiteRecord, policy: str) -> bool:
    """Does the site count as reported under `policy` (one of `POLICIES`)?

    A site the prefilter removed is never reported, under any policy. Raises `ValueError` for an
    unknown policy.
    """
    if record.status == "prefiltered":  # removed by the deterministic prefilter in every arm
        return False
    if policy == "analyzer":
        return True
    if policy == "not_dismissed":
        return record.verdict != "false_positive"
    if policy == "confirmed":
        return record.verdict == "true_positive"
    raise ValueError(f"unknown policy {policy!r}")


# ---------------------------------------------------------------------------- per case


@dataclass(frozen=True)
class CaseMetrics:
    """One case's counts under a policy; IRIS's per-case numbers are derived from them."""

    reported: int
    tp_sites: int  # reported sites that match a vulnerability (#VulPath)
    decoy_sites: int
    unlabelled_sites: int
    vulns_total: int  # vulnerabilities the case labels
    vulns_hit: int  # ... of which some reported site matches

    @property
    def detected(self) -> bool:
        """IRIS's recall for the case: some reported site matches a vulnerability."""
        return self.vulns_hit > 0

    @property
    def precision(self) -> float | None:
        """Reported sites that are real, as a share; None if nothing was reported."""
        return self.tp_sites / self.reported if self.reported else None

    @property
    def f1(self) -> float:
        """IRIS's F1, with recall 1 if the case was detected and 0 if not. 0 if nothing was reported."""
        p, r = self.precision, 1.0 if self.detected else 0.0
        return 0.0 if p is None or p + r == 0 else 2 * p * r / (p + r)


def case_metrics(vulnerability_ids: Sequence[str], records: Sequence[SiteRecord], policy: str) -> CaseMetrics:
    """The `CaseMetrics` of one case: `vulnerability_ids` are the vulnerabilities it labels, `records` its sites."""
    shown = [r for r in records if is_reported(r, policy)]
    hit = {v for r in shown for v in r.vulnerabilities}
    return CaseMetrics(
        reported=len(shown),
        tp_sites=sum(r.outcome == "tp" for r in shown),
        decoy_sites=sum(r.outcome == "decoy" for r in shown),
        unlabelled_sites=sum(r.outcome == "unlabelled" for r in shown),
        vulns_total=len(vulnerability_ids),
        vulns_hit=len(hit & set(vulnerability_ids)),
    )


# ---------------------------------------------------------------------------- aggregate


@dataclass(frozen=True)
class Aggregate:
    """Metrics over all cases: IRIS's #Detected (`detected`), AvgFDR (`avg_fdr`) and AvgF1 (`avg_f1`), and site totals."""

    cases: int
    detected: int  # cases in which some reported site matches a vulnerability
    avg_fdr: float | None  # None if no case reported anything
    avg_f1: float
    reported: int
    tp_sites: int
    decoy_sites: int
    unlabelled_sites: int
    vulns_total: int
    vulns_hit: int

    @property
    def fp_sites(self) -> int:
        """Decoy and unlabelled sites together: what IRIS counts as false positives."""
        return self.decoy_sites + self.unlabelled_sites

    @property
    def vuln_recall(self) -> float | None:
        """The share of labelled vulnerabilities that some reported site matches (IRIS's recall is per case)."""
        return self.vulns_hit / self.vulns_total if self.vulns_total else None

    @property
    def precision(self) -> float | None:
        """Pooled over all sites (IRIS's AvgFDR averages per case instead)."""
        return self.tp_sites / self.reported if self.reported else None


def aggregate(cases: Sequence[CaseMetrics]) -> Aggregate:
    """Combine per-case metrics. AvgFDR averages over the cases that reported something, AvgF1 over all."""
    reporting = [c for c in cases if c.reported]
    return Aggregate(
        cases=len(cases),
        detected=sum(c.detected for c in cases),
        avg_fdr=mean(1 - c.precision for c in reporting) if reporting else None,  # type: ignore[operator]
        avg_f1=mean(c.f1 for c in cases) if cases else 0.0,
        reported=sum(c.reported for c in cases),
        tp_sites=sum(c.tp_sites for c in cases),
        decoy_sites=sum(c.decoy_sites for c in cases),
        unlabelled_sites=sum(c.unlabelled_sites for c in cases),
        vulns_total=sum(c.vulns_total for c in cases),
        vulns_hit=sum(c.vulns_hit for c in cases),
    )


# ------------------------------------------------------------------------ triage quality


@dataclass(frozen=True)
class Confusion:
    """What triage did to the analyzer's sites, split by whether they were real."""

    true_sites: int  # analyzer sites that match a vulnerability
    kept_true: int  # ... of which survive the policy
    false_sites: int  # analyzer sites that are decoys or unlabelled
    removed_false: int  # ... of which the policy removes

    @property
    def lost_true(self) -> int:
        """Real sites the policy removed."""
        return self.true_sites - self.kept_true

    @property
    def kept_false(self) -> int:
        """False sites the policy kept."""
        return self.false_sites - self.removed_false

    @property
    def true_kept_rate(self) -> float | None:
        """The share of real sites kept; None if there were none."""
        return self.kept_true / self.true_sites if self.true_sites else None

    @property
    def false_removed_rate(self) -> float | None:
        """The share of false sites removed; None if there were none."""
        return self.removed_false / self.false_sites if self.false_sites else None


def confusion(records: Sequence[SiteRecord], policy: str) -> Confusion:
    """What `policy` did to the analyzer's sites: which real ones it kept and which false ones it removed."""
    base = [r for r in records if is_reported(r, "analyzer")]
    true = [r for r in base if r.outcome == "tp"]
    false = [r for r in base if r.outcome != "tp"]
    return Confusion(
        true_sites=len(true),
        kept_true=sum(is_reported(r, policy) for r in true),
        false_sites=len(false),
        removed_false=sum(not is_reported(r, policy) for r in false),
    )


def add_confusions(parts: Sequence[Confusion]) -> Confusion:
    """The sum of several confusions (for example one per case)."""
    return Confusion(
        sum(c.true_sites for c in parts), sum(c.kept_true for c in parts),
        sum(c.false_sites for c in parts), sum(c.removed_false for c in parts),
    )


# --------------------------------------------------------------------------- repeats


@dataclass(frozen=True)
class Stat:
    """The mean and range of a number measured once per repeat."""

    mean: float
    low: float
    high: float

    @property
    def spread(self) -> float:
        """How far apart the repeats were: `high` minus `low`."""
        return self.high - self.low


def summarize(values: Sequence[float]) -> Stat:
    """The `Stat` of one value per repeat."""
    return Stat(mean(values), min(values), max(values))


def verdict_flips(runs: Sequence[Sequence[SiteRecord]]) -> int:
    """Sites whose verdict is not the same in every repeat: a direct measure of the model's noise."""
    seen: dict[str, set[str | None]] = {}
    for records in runs:
        for r in records:
            if r.status != "prefiltered":
                seen.setdefault(r.id, set()).add(r.verdict)
    return sum(len(v) > 1 for v in seen.values())
