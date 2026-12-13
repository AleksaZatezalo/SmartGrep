"""Does a reported site match a ground-truth clause?"""

from __future__ import annotations

from dataclasses import dataclass

from ..models import Site, Span
from .case import Case, Clause, Region


def _site_kind_ok(clause: Clause, site: Site) -> bool:
    """Is the site of the kind the clause is limited to (``any``, ``path``, ``stitched``, ``unstitched``, ``pattern``)?"""
    return {
        "any": True,
        "path": site.kind == "path",
        "stitched": site.stitched,
        "unstitched": site.kind == "path" and not site.stitched,
        "pattern": site.kind == "pattern",
    }[clause.site]


def _location(site: Site) -> Span:
    """The lines a site flags, as a span. Used for a site with no path, and so no steps, to look at."""
    return Span(site.path, site.line, 0, site.end_line)


def _covers(region: Region, span: Span) -> bool:
    """Does the region overlap the span (a span is its first to last line)?"""
    return region.covers(span.path, span.line, span.last_line)


def clause_matches(clause: Clause, site: Site) -> bool:
    """Every part of the clause that is given must hold for the site.

    * ``source``: a path site whose first source step lies in the region.
    * ``sink``: where the site ends, which for a pattern site is the location it flags.
    * ``through``: any step of the path (or the location of a pattern site).
    """
    if not _site_kind_ok(clause, site):
        return False
    steps = site.steps
    if clause.source is not None:
        src = next((s for s in steps if s.kind == "source"), None)
        if src is None or not _covers(clause.source, src.span):
            return False
    if clause.sink is not None:
        if steps:
            snk = next((s for s in reversed(steps) if s.kind == "sink"), steps[-1])
            where = snk.span
        else:
            where = _location(site)
        if not _covers(clause.sink, where):
            return False
    if clause.through is not None:
        spans = [s.span for s in steps] or [_location(site)]
        if not any(_covers(clause.through, sp) for sp in spans):
            return False
    return True


@dataclass(frozen=True)
class Match:
    """The ids of the labels a site matched: its vulnerabilities and its decoys."""

    vulnerabilities: tuple[str, ...] = ()
    decoys: tuple[str, ...] = ()

    @property
    def outcome(self) -> str:
        """``tp`` if it matches a vulnerability, else ``decoy`` if it matches a decoy, else ``unlabelled``.

        A vulnerability wins over a decoy, so labels must not overlap; `ambiguous` flags the cases where they do.
        """
        if self.vulnerabilities:
            return "tp"
        return "decoy" if self.decoys else "unlabelled"

    @property
    def ambiguous(self) -> bool:
        """True if the site matches both a vulnerability and a decoy, which means the labels overlap."""
        return bool(self.vulnerabilities and self.decoys)


def label_site(case: Case, site: Site) -> Match:
    """The vulnerabilities and decoys of `case` that `site` matches (each if any of its clauses does)."""
    vulns = tuple(v.id for v in case.vulnerabilities if any(clause_matches(c, site) for c in v.clauses))
    decoys = tuple(d.id for d in case.decoys if any(clause_matches(c, site) for c in d.clauses))
    return Match(vulns, decoys)
