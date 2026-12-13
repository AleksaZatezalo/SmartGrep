"""Run a benchmark: scan each case once, then triage it under every configuration.

The expensive and the cheap parts are kept apart. Scanning (opengrep, a few seconds to minutes
per case) does not depend on any model setting, so each case is scanned once and cached on disk.
Each configuration then rebuilds the sites and prompts from the cached scan (cheap) and asks the
model. With the LLM cache underneath, rerunning a sweep costs only what is new.
"""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
import time
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Callable, Sequence

from ..llm import LLM, estimate_input_tokens
from ..prompts import SYSTEM_PROMPT
from ..pipeline import (
    PipelineError, RuleSet, ScanSettings, Scanned, assemble_findings, make_sites, resolve_rules, scan,
)
from ..scanner import ScanError, opengrep_version
from ..triage import run_triage
from .case import Benchmark, Case
from .matching import label_site
from .metrics import record_site
from .results import CaseRun, EvalConfig, EvalResults, Run

SCAN_CACHE_VERSION = "1"  # part of every scan's cache key: bump it when what a cached scan holds changes
Log = Callable[[str], None]


@dataclass
class Plan:
    """How many model calls a sweep would make, counted before any is made."""

    new_calls: int = 0
    new_tokens: int = 0  # estimated input tokens of the new calls
    cached_calls: int = 0

    def add(self, prompt: str, cached: bool) -> None:
        """Count one prompt, as an answer that is already cached or as a new call (and estimate its tokens)."""
        if cached:
            self.cached_calls += 1
        else:
            self.new_calls += 1
            self.new_tokens += estimate_input_tokens([prompt])


# ------------------------------------------------------------------------ scan cache


def case_digest(case: Case, rules: RuleSet, settings: ScanSettings, opengrep: str) -> str:
    """Identifies everything a case's scan depends on: code, labels, rules, scan settings, engine.

    The labels (the case file) are hashed by content. The code is identified by file names, sizes and
    modification times, which is fast, but means that touching a file makes the case scan again.
    """
    h = hashlib.sha1()
    h.update(f"{SCAN_CACHE_VERSION}|{opengrep}|{rules.key}|{json.dumps(rules.meta.get('dirs'))}".encode())
    h.update(json.dumps([settings.taint_intrafile, settings.excludes, settings.includes,
                         sorted(settings.categories or []), settings.min_severity, sorted(settings.cwes or [])]).encode())
    if case.source:
        h.update(case.source.read_bytes())
    for dirpath, dirnames, filenames in os.walk(case.root):
        dirnames[:] = sorted(d for d in dirnames if d != ".git")
        for name in sorted(filenames):
            st = (Path(dirpath) / name).stat()
            h.update(f"{Path(dirpath, name).relative_to(case.root)}|{st.st_size}|{st.st_mtime_ns}".encode())
    return h.hexdigest()[:16]


def _atomic_write(path: Path, text: str) -> None:
    """Write `text` to `path` through a temporary file and a rename, so a reader never sees half a file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, suffix=".tmp")
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(text)
    os.replace(tmp, path)


def save_scan(entry: Path, scanned: Scanned, *, stitch_attempted: bool) -> None:
    """Store a scan in the cache directory `entry` as three JSON files.

    ``scan.json`` is the raw opengrep output, ``bridge.json`` the raw bridge scan (``null`` if there was
    none) and ``meta.json`` the rest. `stitch_attempted` says whether stitching was asked for, which
    decides whether the entry can serve a later run that wants it.
    """
    _atomic_write(entry / "scan.json", json.dumps(scanned.raw))
    _atomic_write(entry / "bridge.json", json.dumps(scanned.bridge))
    _atomic_write(
        entry / "meta.json",
        json.dumps({"stitch_info": scanned.stitch_info, "opengrep": scanned.opengrep,
                    "rules_meta": scanned.rules_meta, "stitch_attempted": stitch_attempted}),
    )


def load_scan(entry: Path) -> tuple[Scanned, bool] | None:
    """The scan stored in `entry` and whether stitching was attempted for it, or None if it is missing or unreadable."""
    try:
        meta = json.loads((entry / "meta.json").read_text(encoding="utf-8"))
        return (
            Scanned(
                raw=json.loads((entry / "scan.json").read_text(encoding="utf-8")),
                bridge=json.loads((entry / "bridge.json").read_text(encoding="utf-8")),
                stitch_info=meta["stitch_info"], opengrep=meta["opengrep"], rules_meta=meta["rules_meta"],
            ),
            bool(meta["stitch_attempted"]),
        )
    except (OSError, ValueError, KeyError):
        return None


def case_settings(base: ScanSettings, case: Case, *, stitch: bool) -> ScanSettings:
    """The scan settings for one case: the run's, narrowed by the case's own scope and file selection."""
    return replace(
        base, stitch=stitch, excludes=(*base.excludes, *case.excludes), includes=(*base.includes, *case.includes),
        cwes=frozenset(case.scope_cwes) or base.cwes,
    )


def describe_rules(metas: Sequence[dict]) -> str:
    """One line for the report: the custom rule sets used, and the pack once with every directory taken from it."""
    parts: list[str] = []
    pack_dirs: list[str] = []
    commit = None
    for meta in metas:
        if meta.get("source") == "opengrep-rules":
            commit = meta.get("commit") or commit
            pack_dirs += [d for d in meta.get("dirs", []) if d not in pack_dirs]
        elif meta.get("description") and meta["description"] not in parts:
            parts.append(str(meta["description"]))
    if pack_dirs:
        parts.append(f"opengrep-rules @ {str(commit)[:8]} ({', '.join(pack_dirs)})")
    return "; ".join(parts)


def make_scanner(
    *,
    state: Path,
    base: ScanSettings = ScanSettings(),
    rules_override: Sequence[Path] | None = None,
    binary: str | None = None,
    refresh: bool = False,
    log: Log = lambda _m: None,
) -> Callable[[Case, bool], Scanned]:
    """A function that scans a case (opengrep, plus the bridge scan if wanted), cached under `state`."""

    def scanner(case: Case, need_stitch: bool) -> Scanned:
        """The case's scan, from the cache if its digest matches, otherwise scanned now and stored.

        With `refresh` the cache is ignored (but still written). Errors say which case failed.
        """
        try:
            rules_dirs = list(rules_override) if rules_override else (list(case.rules) or None)
            rules = resolve_rules(rules_dirs=rules_dirs, langs=None, target=case.root, state=state, log=log)
            settings = case_settings(base, case, stitch=need_stitch)
            entry = state / "eval-cache" / f"{case.id}-{case_digest(case, rules, settings, opengrep_version(binary or 'opengrep'))}"
            if not refresh:
                hit = load_scan(entry)
                # A scan made without stitching cannot serve a run that needs stitching.
                if hit and (hit[1] or not need_stitch):
                    log(f"  {case.id}: scan cached")
                    return hit[0]
            log(f"  {case.id}: scanning ...")
            scanned = scan(case.root, rules, settings, out_dir=entry, binary=binary, log=log)
            save_scan(entry, scanned, stitch_attempted=need_stitch)
            return scanned
        except (PipelineError, ScanError) as exc:
            raise type(exc)(f"case {case.id}: {exc}") from exc

    return scanner


# ------------------------------------------------------------------------------- run


def run_benchmark(
    benchmark: Benchmark,
    configs: Sequence[EvalConfig],
    *,
    scanner: Callable[[Case, bool], Scanned],
    llm_factory: Callable[[EvalConfig, str], LLM] | None,
    base: ScanSettings = ScanSettings(),
    repeats: int = 1,
    concurrency: int = 4,
    dry_run: bool = False,
    max_calls: int | None = None,
    log: Log = lambda _m: None,
) -> EvalResults:
    """Evaluate every configuration on every case.

    `scanner(case, need_stitch)` returns the case's scan. `llm_factory(config, salt)` returns the
    model client for a configuration; the salt is "" for a single run and ``rep<N>`` when repeating,
    so repeats sample the model afresh instead of replaying the cache. With `dry_run` nothing is sent
    to a model and the analyzer baseline is still computed.

    Before any model call, the number of new calls the sweep needs is counted (answers already in
    the cache are free); with `max_calls` set, a sweep that needs more raises `PipelineError`.
    """
    if not configs:
        raise PipelineError("no configurations to evaluate")
    if not dry_run and llm_factory is None:
        raise PipelineError("an LLM factory is required unless dry_run is set")
    started = time.time()
    # One scan per case serves every configuration. Scan with stitching if any of them wants it:
    # a configuration that does not ignores the bridge scan when it assembles its findings.
    need_stitch = any(c.stitch for c in configs)
    log(f"scanning {len(benchmark.cases)} case(s)")
    scanned = {case.id: scanner(case, need_stitch) for case in benchmark.cases}

    def build(config: EvalConfig, case: Case):
        """The sites, stitching counters and dropped-finding counts of one case under one configuration."""
        s = case_settings(base, case, stitch=config.stitch)
        findings, info = assemble_findings(scanned[case.id], s, target=case.root)
        sites, dropped = make_sites(findings, case.root, s, config.context())
        return sites, info, dropped

    def salt_for(rep: int) -> str:
        """A single run uses no salt; with repeats each gets its own, so it asks the model afresh."""
        return "" if repeats == 1 else f"rep{rep}"

    # Plan before spending anything. What the model sees depends only on the stitching and context
    # settings, so prompts are built once per such combination, not once per model or repeat.
    prompts: dict[tuple, list[str]] = {}
    plan = Plan()
    for config in configs:
        key_base = (config.stitch, config.context_lines, config.whole_function_lines)
        for case in benchmark.cases:
            if (*key_base, case.id) not in prompts:
                prompts[(*key_base, case.id)] = [s.prompt or "" for s in build(config, case)[0] if s.status == "pending"]
        for rep in range(repeats):
            llm = None if dry_run else llm_factory(config, salt_for(rep))  # type: ignore[misc]
            is_cached = getattr(llm, "is_cached", None)
            for case in benchmark.cases:
                for prompt in prompts[(*key_base, case.id)]:
                    plan.add(prompt, bool(is_cached and is_cached(SYSTEM_PROMPT, prompt)))
    if not dry_run and max_calls is not None and plan.new_calls > max_calls:
        raise PipelineError(
            f"this sweep needs up to {plan.new_calls} new LLM calls (limit {max_calls}); "
            f"{plan.cached_calls} more are already cached and free. Raise --max-calls or narrow the sweep."
        )
    log(f"{len(configs)} configuration(s) x {repeats} repeat(s): up to {plan.new_calls} new LLM call(s) "
        f"(about {plan.new_tokens:,} input tokens), {plan.cached_calls} already cached")

    # Judge every case under every configuration and repeat, in order.
    runs: list[Run] = []
    for ci, config in enumerate(configs, 1):
        for rep in range(repeats):
            llm = None if dry_run else llm_factory(config, salt_for(rep))  # type: ignore[misc]
            tag = f"[{ci}/{len(configs)}]" + (f" repeat {rep + 1}/{repeats}" if repeats > 1 else "")
            log(f"{tag} {config.name}")
            case_runs: list[CaseRun] = []
            for case in benchmark.cases:
                t0 = time.time()
                sites, info, dropped = build(config, case)
                pending = sum(1 for s in sites if s.status == "pending")
                chars = sum(len(s.prompt or "") for s in sites if s.status == "pending")
                stats = run_triage(sites, llm, concurrency=concurrency, dry_run=dry_run)
                records = [record_site(s, label_site(case, s)) for s in sites]
                case_runs.append(
                    CaseRun(
                        case_id=case.id, vulnerabilities=[v.id for v in case.vulnerabilities], records=records,
                        usage=stats.usage.to_dict(), recorded=stats.recorded.to_dict(), seconds=round(time.time() - t0, 2),
                        planned_calls=pending,
                        prompt_chars=chars, stitch=info, dropped=dropped,
                    )
                )
                if stats.aborted:
                    raise PipelineError(f"triage aborted on case {case.id}: {stats.aborted}")
                log(f"    {case.id}: {len(sites)} sites, {pending} judged, {stats.usage.calls} call(s), "
                    f"{stats.usage.cache_hits} cached" + (f", {stats.errors} error(s)" if stats.errors else ""))
            runs.append(Run(config, rep, case_runs))

    some_scan = next(iter(scanned.values()))
    return EvalResults(
        benchmark=benchmark.name,
        description=benchmark.description,
        cases=[{"id": c.id, "vulnerabilities": len(c.vulnerabilities), "decoys": len(c.decoys), "description": c.description} for c in benchmark.cases],
        runs=runs,
        dry_run=dry_run,
        repeats=repeats,
        meta={
            "opengrep": some_scan.opengrep,
            "rules": describe_rules([s.rules_meta for s in scanned.values()]),
            "duration_s": round(time.time() - started, 1), "planned_calls": plan.new_calls + plan.cached_calls,
        },
    )
