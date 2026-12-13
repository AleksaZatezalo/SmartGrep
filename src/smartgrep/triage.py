"""Run the LLM over sites (IRIS stage 8) with caching, propagation and concurrency.

IRIS saves LLM calls in two ways, both kept here:

* Paths are grouped before they are queried (`prefilter.group_sites`), and responses are cached.
* When the model says a taint *source* is not attacker-controlled, every other path fed only by
  that same source is rejected without a call (``origin="propagated"``).

Verdicts are also reconciled with the evidence the model gave (`reconcile`): a path cannot be
a confident true positive while the model's own edge answers or neutralizing step say otherwise.
"""

from __future__ import annotations

import json
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable

from .llm import LLM, FatalLLMError, LLMError, Usage
from .models import Assessment, EdgeAssessment, Site
from .prompts import SYSTEM_PROMPT


@dataclass
class TriageStats:
    """What `run_triage` did, for the summary and the reports."""

    usage: Usage = field(default_factory=Usage)  # spent by this run
    recorded: Usage = field(default_factory=Usage)  # what the answers cost when generated (cache hits included)
    propagated: int = 0  # sites rejected without a call because their source was judged harmless
    errors: int = 0  # sites whose request failed
    reconciled: int = 0  # answers `reconcile` adjusted to fit the model's own evidence
    aborted: str | None = None  # why the run stopped early (a fatal API error), if it did


def to_assessment(data: dict[str, Any], *, origin: str, model: str | None) -> Assessment:
    """An `Assessment` from a reply that passed `llm.validate_assessment`; `origin` is ``llm`` or ``cache``."""
    return Assessment(
        verdict=data["verdict"],
        confidence=data["confidence"],
        explanation=data["explanation"].strip(),
        source_is_false_positive=data["source_is_false_positive"],
        sink_is_false_positive=data["sink_is_false_positive"],
        neutralized_at_step=data["neutralized_at_step"],
        edges=[
            EdgeAssessment(
                edge=e["edge"], resolves_to_callee=e["resolves_to_callee"],
                call_site_reachable=e["call_site_reachable"], taint_preserved=e["taint_preserved"],
                note=e["note"].strip(),
            )
            for e in data["edges"]
        ],
        origin=origin,
        model=model,
    )


def reconcile(a: Assessment, site: Site) -> bool:
    """Make the verdict consistent with the model's own evidence, in place.

    Returns True if anything was changed. A true_positive is downgraded to ``uncertain`` (not
    flipped to false_positive: the contradiction means a human should look) when
    * the model answered "no" to any of the three questions on a call edge, or
    * it named a step at which the value is neutralized.
    Missing or "unsure" edge answers cap the confidence at medium.

    Answers for edges the site does not have are discarded. A downgrade, or an edge the model did
    not answer, is noted at the end of the explanation as ``[SmartGrep: ...]``.
    """
    expected = list(range(1, len(site.edges) + 1))
    a.edges = sorted((e for e in a.edges if e.edge in expected), key=lambda e: e.edge)
    answers = {e.edge: e for e in a.edges}
    notes: list[str] = []
    has_no = has_unsure = False
    for i in expected:
        e = answers.get(i)
        if e is None:
            has_unsure = True
            notes.append(f"edge {i} was not assessed")
            continue
        values = (e.resolves_to_callee, e.call_site_reachable, e.taint_preserved)
        has_no = has_no or "no" in values
        has_unsure = has_unsure or "unsure" in values

    changed = bool(notes)
    if a.verdict == "true_positive":
        if has_no:
            a.verdict, a.confidence = "uncertain", "low"
            notes.append("true_positive was returned although a call edge was judged 'no'; downgraded")
            changed = True
        elif a.neutralized_at_step:
            a.verdict, a.confidence = "uncertain", "low"
            notes.append(f"true_positive was returned although step {a.neutralized_at_step} was named as neutralizing; downgraded")
            changed = True
        elif has_unsure and a.confidence == "high":
            a.confidence = "medium"
            changed = True
    if notes:
        a.explanation = f"{a.explanation} [SmartGrep: {'; '.join(notes)}]"
    return changed


def write_prompts(sites: list[Site], directory: Path) -> None:
    """Persist what the model saw (and, once available, what it said) for every site."""
    directory.mkdir(parents=True, exist_ok=True)
    for site in sites:
        if site.prompt is None:
            continue
        entry = {
            "site": site.id,
            "location": f"{site.path}:{site.line}",
            "kind": site.kind,
            "stitched": site.stitched,
            "status": site.status,
            "prompt": site.prompt,
            "assessment": asdict(site.assessment) if site.assessment else None,
            "error": site.reason if site.status == "error" else None,
        }
        (directory / f"{site.id}.json").write_text(json.dumps(entry, indent=2, ensure_ascii=False))


def run_triage(
    sites: list[Site],
    llm: LLM | None,
    *,
    concurrency: int = 4,
    max_sites: int | None = None,
    dry_run: bool = False,
    system: str = SYSTEM_PROMPT,
    progress: Callable[[int, int, Site], None] | None = None,
) -> TriageStats:
    """Ask the model about every pending site and record the answer on the site, in place.

    Sites are taken in priority order (`Site.sort_key`). `max_sites` keeps the first N and marks
    the rest ``not_triaged``. With `dry_run` nothing is sent and every pending site is marked
    ``not_triaged``, so `llm` may be None. Otherwise up to `concurrency` requests run at once, under
    the `system` prompt, and ``progress(done, total, site)`` is called as each site finishes.

    A site ends up ``triaged``, or ``error`` if its own request failed; that does not affect the
    others. A `FatalLLMError` (bad key, unknown model) stops the run: the site that hit it and every
    site that had not started are marked ``not_triaged``, and the cause is in `TriageStats.aborted`.

    Propagation: when the model judges a taint source not attacker-controlled, any other path fed
    only by that source is rejected without a call. Sites run concurrently, so which later sites that
    spares depends on the order the answers arrive in; use ``concurrency=1`` for a repeatable run.
    """
    stats = TriageStats()
    # Only sites that have a prompt and are still undecided; prefiltered sites are already final.
    pending = sorted((s for s in sites if s.status == "pending" and s.prompt), key=lambda s: s.sort_key())

    if max_sites is not None and len(pending) > max_sites:
        for site in pending[max_sites:]:
            site.status, site.reason = "not_triaged", f"over the --max-sites limit ({max_sites})"
        pending = pending[:max_sites]
    if dry_run:
        for site in pending:
            site.status, site.reason = "not_triaged", "dry run"
        return stats
    if not pending:
        return stats
    if llm is None:
        raise ValueError("an LLM client is required unless dry_run is set")

    fp_sources: set[tuple[str, int, int]] = set()  # sources the model judged not attacker-controlled
    lock = threading.Lock()  # guards fp_sources, which every worker thread reads and writes
    abort = threading.Event()  # set by the first fatal error; later sites then do not start

    def work(site: Site) -> tuple[Assessment, Usage, Usage, bool, bool]:
        """Judge one site, on a worker thread. Returns the assessment, the usage and the recorded usage
        of the answer, whether it was propagated (no call made), and whether `reconcile` changed it."""
        if abort.is_set():
            raise FatalLLMError("aborted after an earlier fatal error")
        keys = site.source_keys()
        # A path fed only by a source already judged harmless is rejected without a call. A site with
        # pattern findings riding along is always asked: the source verdict does not speak for those.
        if keys and not site.has_pattern_findings:
            with lock:
                known_fp = keys <= fp_sources
            if known_fp:
                return (
                    Assessment(
                        verdict="false_positive",
                        confidence="medium",
                        explanation="The taint source of this path was judged not attacker-controlled "
                        "in an earlier assessment.",
                        source_is_false_positive=True,
                        origin="propagated",
                    ),
                    Usage(), Usage(), True, False,
                )
        resp = llm.assess(system, site.prompt or "")
        assessment = to_assessment(resp.data, origin="cache" if resp.from_cache else "llm", model=resp.model)
        changed = reconcile(assessment, site)
        # Remember a harmless source so that later paths from it can be rejected without a call.
        if assessment.source_is_false_positive and len(keys) == 1:
            with lock:
                fp_sources.update(keys)
        return assessment, resp.usage, resp.recorded, False, changed

    done = 0
    with ThreadPoolExecutor(max_workers=max(1, concurrency)) as pool:
        futures = {pool.submit(work, s): s for s in pending}
        for future in as_completed(futures):
            site = futures[future]
            try:
                assessment, usage, recorded, propagated, changed = future.result()
            except FatalLLMError as exc:
                # Keep the first cause: the sites that never started raise a secondary
                # "aborted after an earlier fatal error", which must not replace it.
                if stats.aborted is None and "earlier fatal" not in str(exc):
                    stats.aborted = str(exc)
                abort.set()
                site.status, site.reason = "not_triaged", f"aborted: {stats.aborted or exc}"
            except LLMError as exc:
                site.status, site.reason = "error", str(exc)
                stats.errors += 1
            except Exception as exc:  # a bug in one site must not lose the rest of the run
                site.status, site.reason = "error", f"{type(exc).__name__}: {exc}"
                stats.errors += 1
            else:
                site.status, site.assessment = "triaged", assessment
                stats.usage.add(usage)
                stats.recorded.add(recorded)
                stats.propagated += int(propagated)
                stats.reconciled += int(changed)
            done += 1
            if progress:
                progress(done, len(pending), site)
    return stats
