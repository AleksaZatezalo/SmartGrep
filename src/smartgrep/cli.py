"""Command line interface: ``smartgrep scan``, ``smartgrep eval`` and ``smartgrep rules sync``."""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import __version__
from .bench import (
    BenchmarkError, EvalConfig, EvalResults, expand_grid, load_benchmark, make_scanner, render_console,
    render_markdown, run_benchmark, spend,
)
from .context import ContextOptions
from .llm import DEFAULT_MODEL, EFFORTS, AnthropicLLM, CachedLLM, estimate_input_tokens
from .pipeline import (
    PipelineError, ScanSettings, Scanned, assemble_findings, make_sites, parse_categories, parse_cwes, resolve_rules,
    rules_checkout, scan,
)
from .report import counts, stitched_counts, write_reports
from .rules import KNOWN_RULESETS, RULES_COMMIT, RulesError, checkout_head, sync_rules
from .scanner import ScanError, scan_errors
from .triage import run_triage, write_prompts


class CliError(Exception):
    """A problem the user can fix; reported without a traceback."""


def _state_default() -> str:
    """The default ``--state-dir``: ``$SMARTGREP_STATE_DIR`` if it is set, else ``./.smartgrep``."""
    return os.environ.get("SMARTGREP_STATE_DIR", ".smartgrep")


def build_parser() -> argparse.ArgumentParser:
    """The argument parser for ``scan``, ``eval`` and ``rules sync``.

    Each subcommand stores its handler (``cmd_*``) as ``func``, which `main` calls.
    """
    p = argparse.ArgumentParser(
        prog="smartgrep",
        description="Scan with opengrep, then have an LLM triage the findings (IRIS-style contextual analysis).",
    )
    p.add_argument("--version", action="version", version=f"smartgrep {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="scan a path and triage the findings")
    scan.add_argument("target", type=Path, help="directory or file to scan")
    scan.add_argument("--out", type=Path, help="output directory (default: smartgrep-out/<name>-<timestamp>)")
    scan.add_argument("--state-dir", default=_state_default(), help="rules checkout and LLM cache (default: ./.smartgrep or $SMARTGREP_STATE_DIR)")
    scan.add_argument("--quiet", "-q", action="store_true", help="only print the final summary")

    rules = scan.add_argument_group("rules and scanning")
    rules.add_argument("--rules-dir", action="append", type=Path, help="use these rule directories instead of opengrep-rules (repeatable)")
    rules.add_argument("--lang", action="append", choices=KNOWN_RULESETS, metavar="RULESET", help="force opengrep-rules directories instead of detecting them from the target (repeatable)")
    rules.add_argument("--category", action="append", help="keep findings whose rule category matches (repeatable, default: security; 'all' keeps everything)")
    rules.add_argument("--min-severity", choices=["INFO", "WARNING", "ERROR"], help="drop findings below this severity")
    rules.add_argument("--cwe", action="append", metavar="CWE", help="keep only findings for this weakness, e.g. CWE-78 (repeatable; findings with no CWE are dropped)")
    rules.add_argument("--exclude", action="append", default=[], help="pattern passed to opengrep --exclude (repeatable)")
    rules.add_argument("--no-intrafile", action="store_true", help="disable opengrep's intra-file inter-procedural taint analysis")
    rules.add_argument("--no-stitch", action="store_true", help="do not look for taint paths that cross files")
    rules.add_argument("--opengrep-bin", help="path to the opengrep binary")
    rules.add_argument("--opengrep-json", type=Path, help="triage a saved opengrep JSON file instead of running a scan")
    rules.add_argument("--opengrep-bridge-json", type=Path, help="with --opengrep-json: a saved opengrep-bridge.json to stitch from")

    llm = scan.add_argument_group("triage")
    llm.add_argument("--model", default=os.environ.get("SMARTGREP_MODEL", DEFAULT_MODEL), help=f"model to triage with (default: $SMARTGREP_MODEL or {DEFAULT_MODEL})")
    llm.add_argument("--effort", choices=EFFORTS, default=os.environ.get("SMARTGREP_EFFORT", "medium"), help="how much the model thinks (default: medium)")
    llm.add_argument("--max-tokens", type=int, default=8192, help="output limit per call, thinking included (default: 8192)")
    llm.add_argument("--context-lines", type=int, default=ContextOptions.context_lines, help="lines of code shown around each step (default: %(default)s)")
    llm.add_argument("--whole-function-lines", type=int, default=ContextOptions.whole_function_lines, help="show a whole function when it is at most this long, 0 to disable (default: %(default)s)")
    llm.add_argument("--concurrency", type=int, default=4, help="model requests in flight at once (default: %(default)s)")
    llm.add_argument("--max-sites", type=int, help="triage at most this many sites, highest priority first")
    llm.add_argument("--no-prefilter", action="store_true", help="also send findings in test, vendored and minified files")
    llm.add_argument("--refresh", action="store_true", help="ignore cached LLM responses (new ones are still stored)")
    llm.add_argument("--dry-run", action="store_true", help="scan and build prompts, but do not call the API")
    scan.set_defaults(func=cmd_scan)

    ev = sub.add_parser(
        "eval", help="score the analyzer, with and without LLM triage, on cases with known ground truth",
        description="Run benchmark cases through the pipeline and report detections and false positives "
        "(IRIS's metrics) for opengrep alone and after triage. Repeat --model, --effort, --context-lines, "
        "--whole-function-lines to sweep them: every combination is run.",
    )
    ev.add_argument("benchmark", nargs="?", type=Path, help="a benchmark.json, a directory holding one, or a single case file")
    ev.add_argument("--show", type=Path, metavar="RESULTS", help="re-render report.md from a saved results.json and print the tables; scans and calls nothing")
    ev.add_argument("--case", action="append", default=[], metavar="ID", help="run only this case (repeatable)")
    ev.add_argument("--out", type=Path, help="output directory (default: smartgrep-out/eval-<benchmark>-<timestamp>)")
    ev.add_argument("--state-dir", default=_state_default(), help="rules checkout, scan and LLM caches (default: ./.smartgrep or $SMARTGREP_STATE_DIR)")
    ev.add_argument("--quiet", "-q", action="store_true", help="only print the final tables")

    sweep = ev.add_argument_group("sweep (repeatable; every combination is run)")
    sweep.add_argument("--model", action="append", help=f"default: $SMARTGREP_MODEL or {DEFAULT_MODEL}")
    sweep.add_argument("--effort", action="append", choices=EFFORTS, help="default: $SMARTGREP_EFFORT or medium")
    sweep.add_argument("--context-lines", action="append", type=int, help=f"lines of code around each step (default: {ContextOptions.context_lines})")
    sweep.add_argument("--whole-function-lines", action="append", type=int, help=f"show a whole function up to this long (default: {ContextOptions.whole_function_lines})")
    sweep.add_argument("--stitch", choices=["on", "off", "both"], default="on", help="look for taint paths that cross files (default: on)")
    sweep.add_argument("--repeats", type=int, default=1, help="run each configuration this many times, sampling the model afresh, to measure noise")

    run = ev.add_argument_group("running")
    run.add_argument("--dry-run", action="store_true", help="scan and score the analyzer alone; call no model")
    run.add_argument("--max-calls", type=int, default=200, help="refuse to start a sweep needing more new model calls than this (default: %(default)s)")
    run.add_argument("--max-tokens", type=int, default=8192, help="output limit per call, thinking included (default: 8192)")
    run.add_argument("--concurrency", type=int, default=4, help="model requests in flight at once (default: %(default)s)")
    run.add_argument("--refresh", action="store_true", help="ignore cached model answers (new ones are still stored)")
    run.add_argument("--rescan", action="store_true", help="ignore cached opengrep scans")
    run.add_argument("--rules-dir", action="append", type=Path, help="use these rules for every case instead of the case's own or opengrep-rules")
    run.add_argument("--category", action="append", help="keep findings whose rule category matches (default: security)")
    run.add_argument("--min-severity", choices=["INFO", "WARNING", "ERROR"], help="drop findings below this severity")
    run.add_argument("--no-prefilter", action="store_true", help="also judge findings in test, vendored and minified files")
    run.add_argument("--no-intrafile", action="store_true", help="disable opengrep's intra-file inter-procedural taint analysis")
    run.add_argument("--opengrep-bin", help="path to the opengrep binary")
    ev.set_defaults(func=cmd_eval)

    rules_cmd = sub.add_parser("rules", help="manage the opengrep-rules checkout")
    rsub = rules_cmd.add_subparsers(dest="rules_command", required=True)
    sync = rsub.add_parser("sync", help=f"fetch opengrep-rules at the pinned commit ({RULES_COMMIT[:8]})")
    sync.add_argument("--state-dir", default=_state_default(), help="where to keep the checkout (default: ./.smartgrep or $SMARTGREP_STATE_DIR)")
    sync.set_defaults(func=cmd_rules_sync)
    return p


def _logger(quiet: bool):
    """A function that prints a progress line to stderr, or does nothing when `quiet`."""

    def log(message: str) -> None:
        if not quiet:
            print(message, file=sys.stderr, flush=True)

    return log


def cmd_rules_sync(args: argparse.Namespace) -> int:
    """``smartgrep rules sync``: fetch opengrep-rules at the pinned commit into the state directory."""
    dest = sync_rules(rules_checkout(Path(args.state_dir).resolve()), log=_logger(False))
    print(f"opengrep-rules @ {checkout_head(dest)} in {dest}")
    return 0


def cmd_scan(args: argparse.Namespace) -> int:
    """``smartgrep scan``: scan a target, triage the findings, and write the reports.

    The five stages are numbered in the progress output: rules, scan, stitching, grouping into
    sites with their prompts, and triage. ``--opengrep-json`` replaces the first three with a saved
    scan. Returns the exit status: 0 on success, 1 if triage aborted or any site's request failed
    (the reports are still written). A missing target, or a missing API key when there are sites to
    triage, raises `CliError`, which `main` turns into status 2.
    """
    log = _logger(args.quiet)
    started = time.time()
    target = args.target.resolve()
    if not target.exists():
        raise CliError(f"target not found: {target}")
    state = Path(args.state_dir).resolve()
    stamp = time.strftime("%Y%m%d-%H%M%S")
    out = args.out or Path("smartgrep-out") / f"{target.name}-{stamp}"
    out.mkdir(parents=True, exist_ok=True)
    settings = ScanSettings(
        categories=parse_categories(args.category), min_severity=args.min_severity, cwes=parse_cwes(args.cwe),
        prefilter=not args.no_prefilter, stitch=not args.no_stitch, taint_intrafile=not args.no_intrafile,
        excludes=tuple(args.exclude),
    )
    context = ContextOptions(context_lines=args.context_lines, whole_function_lines=args.whole_function_lines)

    # 1-3. rules, scan and stitch (the slow part), or a saved scan
    if args.opengrep_json:
        scanned = Scanned(
            raw=json.loads(args.opengrep_json.read_text(encoding="utf-8")), opengrep="saved scan",
            rules_meta={"source": "saved", "description": f"saved scan {args.opengrep_json}"},
        )
        if args.opengrep_bridge_json:
            scanned.bridge = json.loads(args.opengrep_bridge_json.read_text(encoding="utf-8"))
        elif settings.stitch:
            log("[3/5] stitching skipped (needs a live scan, or --opengrep-bridge-json)")
    else:
        rules = resolve_rules(rules_dirs=args.rules_dir, langs=args.lang, target=target, state=state, log=log)
        log(f"[1/5] rules: {rules.meta['description']}")
        log(f"[2/5] scanning {target} ...")
        scanned = scan(target, rules, settings, out_dir=out, binary=args.opengrep_bin, log=log)
        if settings.stitch:
            log("[3/5] stitching taint paths across files ...")
    (out / "opengrep.json").write_text(json.dumps(scanned.raw), encoding="utf-8")

    findings, stitch_info = assemble_findings(scanned, settings, target=target)
    if stitch_info.get("enabled"):
        log(f"      {stitch_info['callees']} callee candidates, {stitch_info['bridge_rules']} bridge rules, "
            f"{stitch_info.get('bridge_flows', 0)} caller flows -> {stitch_info['stitched_paths']} stitched paths")
    errors = scan_errors(scanned.raw)

    # 4. group into paths, prefilter, build prompts
    sites, dropped = make_sites(findings, target, settings, context)
    to_triage = sum(1 for s in sites if s.status == "pending")
    n_paths = sum(1 for s in sites if s.kind == "path")
    log(f"[4/5] {len(findings)} findings -> {len(sites)} sites ({n_paths} taint paths, "
        f"{sum(1 for s in sites if s.stitched)} stitched; {to_triage} to triage)"
        + (f", dropped {dropped}" if dropped else "")
        + (f", {len(errors)} scan errors" if errors else ""))

    # 5. triage
    llm = None
    if not args.dry_run and to_triage:
        if not (os.environ.get("ANTHROPIC_API_KEY") or os.environ.get("ANTHROPIC_AUTH_TOKEN")):
            raise CliError("ANTHROPIC_API_KEY is not set (use --dry-run to build prompts without calling the API)")
        llm = CachedLLM(
            AnthropicLLM(args.model, effort=args.effort, max_tokens=args.max_tokens),
            state / "cache" / "llm",
            enabled=not args.refresh,
        )
        log(f"[5/5] triage with {args.model} (effort {args.effort}), concurrency {args.concurrency}")

    def progress(done: int, total: int, site) -> None:
        verdict = site.assessment.verdict if site.assessment else site.status
        log(f"  [{done}/{total}] {site.path}:{site.line} -> {verdict}")

    stats = run_triage(
        sites, llm, concurrency=args.concurrency, max_sites=args.max_sites,
        dry_run=args.dry_run, progress=progress,
    )
    write_prompts([s for s in sites if s.prompt], out / "triage")

    # What findings.json records about the run, under "meta" (see docs/output-formats.md).
    meta = {
        "tool": "smartgrep", "version": __version__,
        "target": str(target), "opengrep": scanned.opengrep, "rules": scanned.rules_meta,
        "model": None if args.dry_run else args.model,
        "effort": None if args.dry_run else args.effort,
        "started_at": datetime.fromtimestamp(started, timezone.utc).isoformat(timespec="seconds"),
        "duration_s": round(time.time() - started, 1),
        "dropped": dropped, "scan_errors": len(errors), "scan_error_samples": errors[:5],
        "stitching": stitch_info, "reconciled": stats.reconciled,
        "usage": stats.usage.to_dict(), "propagated": stats.propagated, "dry_run": args.dry_run,
    }
    write_reports(out, meta, sites)
    _print_summary(sites, stats, out, args.dry_run, stitch_info)
    if stats.aborted:
        print(f"\nTriage aborted: {stats.aborted}", file=sys.stderr)
        return 1
    return 1 if stats.errors else 0


def _stitch_values(choice: str) -> tuple[bool, ...]:
    """The stitching settings to sweep for ``--stitch on|off|both`` (``both`` runs with and without)."""
    return {"on": (True,), "off": (False,), "both": (True, False)}[choice]


def cmd_eval(args: argparse.Namespace) -> int:
    """``smartgrep eval``: run a benchmark under every configuration of a sweep, or re-render saved results.

    With ``--show`` nothing is scanned or asked: a saved ``results.json`` is rendered again. Otherwise
    the benchmark is loaded, the repeated options are expanded into configurations (every
    combination), the cases are scanned once and each configuration is judged on them, and
    ``results.json`` and ``report.md`` are written. Returns 0, or 1 if some site could not be judged
    (it then counts as not dismissed). Bad arguments raise `CliError` (status 2).
    """
    log = _logger(args.quiet)
    if (args.benchmark is None) == (args.show is None):
        raise CliError("give a benchmark to run, or --show RESULTS to print a saved one")

    if args.show:
        try:
            results = EvalResults.from_dict(json.loads(args.show.read_text(encoding="utf-8")))
        except (OSError, ValueError, KeyError) as exc:
            raise CliError(f"cannot read results {args.show}: {exc}") from exc
        report = (args.out or args.show.parent) / "report.md"
        report.parent.mkdir(parents=True, exist_ok=True)
        report.write_text(render_markdown(results), encoding="utf-8")
        print(render_console(results))
        print(f"\nReport: {report}")
        return 0

    benchmark = load_benchmark(args.benchmark)
    if args.case:
        benchmark = benchmark.select(args.case)
    state = Path(args.state_dir).resolve()
    out = args.out or Path("smartgrep-out") / f"eval-{benchmark.name}-{time.strftime('%Y%m%d-%H%M%S')}"
    if args.repeats < 1:
        raise CliError("--repeats must be at least 1")

    configs = expand_grid(
        models=args.model or [os.environ.get("SMARTGREP_MODEL", DEFAULT_MODEL)],
        efforts=args.effort or [os.environ.get("SMARTGREP_EFFORT", "medium")],
        context_lines=args.context_lines or [ContextOptions.context_lines],
        whole_function_lines=args.whole_function_lines or [ContextOptions.whole_function_lines],
        stitch=_stitch_values(args.stitch),
        max_tokens=args.max_tokens,
    )
    base = ScanSettings(
        categories=parse_categories(args.category), min_severity=args.min_severity, prefilter=not args.no_prefilter,
        taint_intrafile=not args.no_intrafile,
    )

    if not args.dry_run and not (os.environ.get("ANTHROPIC_API_KEY") or os.environ.get("ANTHROPIC_AUTH_TOKEN")):
        raise CliError("ANTHROPIC_API_KEY is not set (use --dry-run to score the analyzer alone)")

    def make_llm(config: EvalConfig, salt: str) -> CachedLLM:
        # Every configuration (and, with --repeats, every repeat's salt) shares one cache directory;
        # the key tells them apart.
        return CachedLLM(
            AnthropicLLM(config.model, effort=config.effort, max_tokens=config.max_tokens),
            state / "cache" / "llm", enabled=not args.refresh, salt=salt,
        )

    llm_factory = None if args.dry_run else make_llm

    scanner = make_scanner(
        state=state, base=base, rules_override=args.rules_dir, binary=args.opengrep_bin, refresh=args.rescan, log=log,
    )
    results = run_benchmark(
        benchmark, configs, scanner=scanner, llm_factory=llm_factory, base=base, repeats=args.repeats,
        concurrency=args.concurrency, dry_run=args.dry_run, max_calls=args.max_calls, log=log,
    )

    out.mkdir(parents=True, exist_ok=True)
    (out / "results.json").write_text(json.dumps(results.to_dict(), indent=1), encoding="utf-8")
    (out / "report.md").write_text(render_markdown(results), encoding="utf-8")
    print("\n" + render_console(results))
    if not args.dry_run:
        answers, replayed, dollars = spend(results)
        print(f"\n{answers} answers ({replayed} replayed from the cache)"
              + (f", about ${dollars:.2f} to generate" if dollars is not None else ""))
    print(f"Report: {out}/report.md   Results: {out}/results.json")
    errors = sum(run.errors() for run in results.runs)
    if errors:
        print(f"\n{errors} site(s) could not be judged and count as not dismissed; see the report.", file=sys.stderr)
    return 1 if errors else 0


def _print_summary(sites, stats, out: Path, dry_run: bool, stitch_info: dict[str, Any]) -> None:
    """Print the end-of-run summary of a scan: sites per bucket, stitching notes, and tokens used.

    A dry run prints an estimate of the input tokens a real run would send instead.
    """
    c = counts(sites)
    u = stats.usage
    st = stitched_counts(sites)
    print(f"\nSmartGrep: {len(sites)} sites ({sum(1 for s in sites if s.kind == 'path')} taint paths, "
          f"{st['total']} stitched across files)")
    for label, key in (
        ("likely real", "likely_real"), ("needs review", "needs_review"), ("dismissed", "dismissed"),
        ("skipped (path heuristic)", "prefiltered"), ("not triaged", "not_triaged"), ("errors", "error"),
    ):
        if c[key]:
            print(f"  {label:<26}{c[key]:>5}")
    if stitch_info.get("already_reported"):
        print(f"\nStitching dropped {stitch_info['already_reported']} joins that duplicate an already reported sink.")
    if stitch_info.get("capped_names"):
        print(f"Stitching capped these generic names: {stitch_info['capped_names']}")
    if dry_run:
        tokens = estimate_input_tokens(s.prompt or "" for s in sites if s.status == "not_triaged" and s.reason == "dry run")
        print(f"\nDry run: about {tokens:,} input tokens in all (estimate, the system prompt included); see {out}/triage/")
    else:
        print(f"\nLLM calls {u.calls}, cache hits {u.cache_hits}, propagated {stats.propagated}, "
              f"reconciled {stats.reconciled}, tokens in/out {u.input_tokens:,}/{u.output_tokens:,}")
    print(f"Report: {out}/report.md")


def main(argv: list[str] | None = None) -> int:
    """The ``smartgrep`` entry point. Returns the process exit status.

    * 0: success.
    * 1: the run finished but some site's request failed (``scan`` also returns 1 when triage
      aborted on a fatal API error). The reports are written.
    * 2: a problem the user can fix: a missing target or key, a bad rules directory or benchmark,
      opengrep missing or unusable, or (for ``eval``) a fatal API error. The message goes to
      stderr, without a traceback. (Invalid arguments also exit with 2, from argparse.)
    * 130: interrupted with Ctrl-C.
    """
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except (CliError, PipelineError, ScanError, RulesError, BenchmarkError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
