"""Render evaluation results as a console table and a markdown report."""

from __future__ import annotations

from statistics import mean
from typing import Callable, Sequence

from .metrics import POLICY_TITLES, SiteRecord, add_confusions, confusion, is_reported, summarize, verdict_flips
from .results import EvalConfig, EvalResults, Run

BASELINE = "analyzer"  # the policy that means "no triage": every site the analyzer produced

# --------------------------------------------------------------------------- formatting


def _spread(values: Sequence[float], fmt: Callable[[float], str]) -> str:
    """One value if all repeats agree, else the mean with the range."""
    if len(set(values)) == 1:
        return fmt(values[0])
    s = summarize(values)
    return f"{fmt(s.mean)} ({fmt(s.low)}..{fmt(s.high)})"


def _int(v: float) -> str:
    """A whole number, or one decimal if it is not whole (a mean over repeats can be fractional)."""
    return f"{v:.0f}" if float(v).is_integer() else f"{v:.1f}"


def _pct(v: float) -> str:
    """A fraction as a percentage with one decimal: 0.471 becomes ``47.1%``."""
    return f"{100 * v:.1f}%"


def _f2(v: float) -> str:
    """Two decimals (for F1)."""
    return f"{v:.2f}"


def _money(v: float) -> str:
    """Dollars, with three decimals under $1 so that small costs stay visible."""
    return f"${v:.3f}" if v < 1 else f"${v:.2f}"


def _ratio(num: Sequence[int], den: Sequence[int]) -> str:
    """`kept/total`; the total is the same in every repeat because the analyzer's sites are."""
    return f"{_spread(num, _int)}/{_int(den[0])}" if den and den[0] else "-"


def _table(headers: Sequence[str], rows: Sequence[Sequence[str]]) -> list[str]:
    """A markdown table, as lines."""
    out = ["| " + " | ".join(headers) + " |", "|" + "|".join("---" for _ in headers) + "|"]
    return out + ["| " + " | ".join(r) + " |" for r in rows]


def _plain(headers: Sequence[str], rows: Sequence[Sequence[str]]) -> list[str]:
    """A fixed-width text table for the terminal, each column as wide as its widest cell."""
    widths = [max(len(h), *(len(r[i]) for r in rows)) for i, h in enumerate(headers)]

    def line(cells: Sequence[str]) -> str:
        return "  ".join(c.ljust(w) for c, w in zip(cells, widths)).rstrip()

    return [line(headers), line(["-" * w for w in widths]), *(line(r) for r in rows)]


def _clip(text: str, n: int = 190) -> str:
    """`text` on one line, cut to `n` characters with an ellipsis."""
    text = " ".join(text.split())
    return text if len(text) <= n else text[: n - 1] + "…"


# ------------------------------------------------------------------------------ tables

# The columns of the comparison table, in order. A column is shown only if some row has it; the
# console table leaves out the widest ones.
MARKDOWN_COLUMNS = (
    "configuration", "detected", "AvgFDR", "AvgF1", "sites", "real", "decoy+unlabelled", "vulns found",
    "real kept", "false removed", "calls (cached)", "tokens in/out", "est. cost",
)
CONSOLE_COLUMNS = (
    "configuration", "detected", "AvgFDR", "AvgF1", "sites", "real", "decoy+unlabelled",
    "real kept", "false removed", "est. cost",
)


def _baselines(results: EvalResults) -> list[tuple[str, Run]]:
    """The analyzer-alone run for each stitching setting present (it does not depend on the model)."""
    seen: dict[bool, Run] = {}
    for run in results.runs:
        seen.setdefault(run.config.stitch, run)
    return [
        (f"analyzer alone ({'with' if st else 'without'} stitching)", run)
        for st, run in sorted(seen.items(), reverse=True)
    ]


def _fdr(aggs) -> str:
    """AvgFDR over the runs as a percentage (with the range across repeats), or ``-`` if none reported anything."""
    vals = [a.avg_fdr for a in aggs if a.avg_fdr is not None]
    return _spread(vals, _pct) if vals else "-"


def baseline_row(label: str, run: Run) -> dict[str, str]:
    """The table row (column name -> cell text) for the analyzer alone, from one run."""
    a = run.aggregate(BASELINE)
    return {
        "configuration": label, "detected": f"{a.detected}/{a.cases}", "AvgFDR": _fdr([a]), "AvgF1": _f2(a.avg_f1),
        "sites": str(a.reported), "real": str(a.tp_sites), "decoy+unlabelled": f"{a.decoy_sites}+{a.unlabelled_sites}",
        "vulns found": f"{a.vulns_hit}/{a.vulns_total}",
    }


def config_row(config: EvalConfig, runs: Sequence[Run], policy: str) -> dict[str, str]:
    """The table row for one configuration under `policy`: the metrics, what triage did to the
    analyzer's sites, and the calls and cost. With repeats, a cell shows the mean and range."""
    aggs = [r.aggregate(policy) for r in runs]
    conf = [r.confusion(policy) for r in runs]
    usage = [r.usage() for r in runs]
    recorded = [r.recorded() for r in runs]
    costs = [r.cost() for r in runs]
    return {
        "configuration": config.name,
        "detected": f"{_spread([a.detected for a in aggs], _int)}/{aggs[0].cases}",
        "AvgFDR": _fdr(aggs),
        "AvgF1": _spread([a.avg_f1 for a in aggs], _f2),
        "sites": _spread([a.reported for a in aggs], _int),
        "real": _spread([a.tp_sites for a in aggs], _int),
        "decoy+unlabelled": f"{_spread([a.decoy_sites for a in aggs], _int)}+{_spread([a.unlabelled_sites for a in aggs], _int)}",
        "vulns found": f"{_spread([a.vulns_hit for a in aggs], _int)}/{aggs[0].vulns_total}",
        "real kept": _ratio([c.kept_true for c in conf], [c.true_sites for c in conf]),
        "false removed": _ratio([c.removed_false for c in conf], [c.false_sites for c in conf]),
        "calls (cached)": f"{mean(u.get('calls', 0) for u in usage):.0f} ({mean(u.get('cache_hits', 0) for u in usage):.0f})",
        "tokens in/out": f"{mean(u.get('input_tokens', 0) for u in recorded):,.0f}/{mean(u.get('output_tokens', 0) for u in recorded):,.0f}",
        "est. cost": _spread([c for c in costs if c is not None], _money) if all(c is not None for c in costs) else "-",
    }


def comparison_rows(results: EvalResults, policy: str) -> list[dict[str, str]]:
    """One row per baseline, then one per configuration, for a reporting policy."""
    rows = [baseline_row(label, run) for label, run in _baselines(results)]
    if not results.dry_run:
        rows += [config_row(c, results.runs_for(c), policy) for c in results.configs()]
    return rows


def _render(rows: Sequence[dict[str, str]], columns: Sequence[str], plain: bool) -> list[str]:
    """Rows as a table limited to `columns` (those no row has are left out): plain text, or markdown."""
    cols = [c for c in columns if any(c in r for r in rows)]
    cells = [[r.get(c, "") for c in cols] for r in rows]
    return (_plain if plain else _table)(cols, cells)


# ------------------------------------------------------------------- what triage did, by kind


def site_kind(record: SiteRecord) -> str:
    """The kind a site is listed under: ``stitched path``, ``path`` or ``pattern``."""
    if record.stitched:
        return "stitched path"
    return "path" if record.kind == "path" else "pattern"


KINDS = ("path", "stitched path", "pattern")


def by_kind_rows(results: EvalResults, policy: str = "not_dismissed") -> list[list[str]]:
    """What triage did to the analyzer's sites of each kind (plain path, stitched join, pattern-only)."""
    rows: list[list[str]] = []
    for config in results.configs():
        runs = results.runs_for(config)
        for kind in KINDS:
            conf = [
                add_confusions([confusion([r for r in c.records if site_kind(r) == kind], policy) for c in run.cases])
                for run in runs
            ]
            if not conf[0].true_sites and not conf[0].false_sites:
                continue
            rows.append([
                config.name, kind,
                _ratio([c.kept_true for c in conf], [c.true_sites for c in conf]),
                _ratio([c.removed_false for c in conf], [c.false_sites for c in conf]),
            ])
    return rows


# ----------------------------------------------------------------------- diagnostics


def _first_runs(results: EvalResults) -> list[Run]:
    """The first repeat of each configuration: the diagnostics list one run's mistakes, not every repeat's."""
    return [results.runs_for(c)[0] for c in results.configs()]


def lost_real(run: Run) -> list[tuple[str, SiteRecord]]:
    """Real sites the analyzer found that triage dismissed."""
    return [
        (c.case_id, r) for c in run.cases for r in c.records
        if r.status != "prefiltered" and r.outcome == "tp" and r.verdict == "false_positive"
    ]


def surviving_false(run: Run, policy: str = "not_dismissed") -> list[tuple[str, SiteRecord]]:
    """Decoys and unlabelled sites that triage kept."""
    return [
        (c.case_id, r) for c in run.cases for r in c.records
        if r.status != "prefiltered" and r.outcome != "tp" and is_reported(r, policy)
    ]


def unlabelled(run: Run) -> list[tuple[str, SiteRecord]]:
    """Sites the analyzer reported that match no label: IRIS counts them as false positives."""
    return [(c.case_id, r) for c in run.cases for r in c.records if r.status != "prefiltered" and r.outcome == "unlabelled"]


def ambiguous(run: Run) -> list[tuple[str, SiteRecord]]:
    """Sites that match both a vulnerability and a decoy, which means the labels overlap."""
    return [(c.case_id, r) for c in run.cases for r in c.records if r.ambiguous]


def coverage_gaps(run: Run) -> tuple[list[tuple[str, str]], list[tuple[str, str]]]:
    """Vulnerabilities no triage can recover: (never reported by the analyzer, reported only to be
    removed by the prefilter's path heuristics)."""
    never: list[tuple[str, str]] = []
    prefiltered: list[tuple[str, str]] = []
    for c in run.cases:
        reported = {v for r in c.records if r.status != "prefiltered" for v in r.vulnerabilities}
        filtered = {v for r in c.records if r.status == "prefiltered" for v in r.vulnerabilities}
        for v in c.vulnerabilities:
            if v in reported:
                continue
            (prefiltered if v in filtered else never).append((c.case_id, v))
    return never, prefiltered


def _site_line(case_id: str, r: SiteRecord) -> str:
    """One bullet about a site: its case, location, labels and (if it was judged) the verdict with its reason."""
    where = f"`{case_id}` {r.summary}"
    labels = ", ".join(r.vulnerabilities or r.decoys) or "unlabelled"
    if r.verdict is None:
        return f"- {where} [{labels}] {r.status}"
    return f"- {where} [{labels}] **{r.verdict}** ({r.confidence}): {_clip(r.explanation)}"


def _kept(record: SiteRecord, policy: str) -> bool:
    """Is the site still reported under `policy`? (Prefiltered sites never are.)"""
    return record.status != "prefiltered" and is_reported(record, policy)


def spend(results: EvalResults) -> tuple[int, int, float | None]:
    """(answers, of which replayed from the cache, estimated dollars) over every run.

    The dollars are what generating the answers cost, whether or not this invocation paid for them;
    None if any model's price is unknown.
    """
    answers = sum(r.recorded().get("calls", 0) for r in results.runs)
    replayed = sum(r.usage().get("cache_hits", 0) for r in results.runs)
    costs = [r.cost() for r in results.runs]
    return answers, replayed, (None if any(c is None for c in costs) else sum(c for c in costs if c is not None))


# ------------------------------------------------------------------------------- report


def render_markdown(results: EvalResults) -> str:
    """The evaluation's report.md.

    It explains the metrics, then gives the comparison tables (for a dry run, the analyzer baseline
    only), a per-case table, what triage did by kind of site, where the labels and the analyzer
    disagree, the sites triage got wrong, and, when the sweep repeated runs, how noisy the verdicts were.
    """
    n_cases = len(results.cases)
    n_vuln = sum(c["vulnerabilities"] for c in results.cases)
    n_decoy = sum(c["decoys"] for c in results.cases)
    lines = [
        f"# Evaluation: {results.benchmark}",
        "",
        f"{n_cases} case(s), {n_vuln} labelled vulnerabilities, {n_decoy} labelled decoys. "
        f"Opengrep {results.meta.get('opengrep')}; rules: {results.meta.get('rules')}.",
    ]
    if results.description:
        lines += ["", results.description]
    if results.dry_run:
        lines += ["", "**Dry run**: no model was called. Only the analyzer baseline is scored."]
    lines += [
        "",
        "Metrics follow IRIS. *detected* counts cases where at least one reported site matches a vulnerability. "
        "*AvgFDR* is the mean, over the cases that reported anything, of the share of reported sites that match no "
        "vulnerability; it is an upper bound, because a real but unlabelled finding counts against the tool. "
        "*AvgF1* is the mean per-case F1, with recall 1 if the case was detected and 0 if not. "
        "*real kept* and *false removed* say what triage did to the analyzer's own sites. "
        "Cost is estimated from the tokens the answers used (thinking included) at list prices.",
    ]

    for policy in [] if results.dry_run else ["not_dismissed", "confirmed"]:
        lines += ["", f"## {POLICY_TITLES[policy].capitalize()}", ""]
        lines += _render(comparison_rows(results, policy), MARKDOWN_COLUMNS, plain=False)
    if results.dry_run:
        lines += ["", "## Analyzer baseline", ""] + _render(comparison_rows(results, BASELINE), MARKDOWN_COLUMNS, plain=False)
    if not results.dry_run:
        answers, replayed, dollars = spend(results)
        lines += [
            "",
            f"{answers} answer(s) in total ({replayed} replayed from the cache), "
            + (f"about {_money(dollars)} to generate." if dollars is not None else "cost unknown for this model."),
        ]

    runs = _first_runs(results)
    base_run = runs[0]
    propagated = [(r.config.name, sum(x.origin == "propagated" for x in r.records())) for r in runs]
    if any(n for _, n in propagated):
        lines += [
            "",
            "Some sites were dismissed by propagation instead of being judged: another path with the same source had been "
            "judged not attacker-controlled. Which sites that happens to depends on the order answers arrive in when "
            "`--concurrency` is above 1 (use 1 for exact repeatability): "
            + ", ".join(f"{name}: {n}" for name, n in propagated if n) + ".",
        ]
    lines += ["", "## Per case", "", "Each cell is `real/false` sites reported; the configuration columns are after triage (not dismissed).", ""]
    cols = ["case", "vulns", "analyzer"] + ([] if results.dry_run else [c.name for c in results.configs()])
    rows = []
    for ci, case in enumerate(results.cases):

        def cell(run: Run, policy: str) -> str:
            shown = [r for r in run.cases[ci].records if _kept(r, policy)]
            return f"{sum(r.outcome == 'tp' for r in shown)}/{sum(r.outcome != 'tp' for r in shown)}"

        rows.append(
            [f"`{case['id']}`", str(case["vulnerabilities"]), cell(base_run, BASELINE)]
            + ([] if results.dry_run else [cell(r, "not_dismissed") for r in runs])
        )
    lines += _table(cols, rows)

    if not results.dry_run:
        kind_rows = by_kind_rows(results)
        if kind_rows:
            lines += [
                "", "## By kind of site", "",
                "Whether triage treats a taint path inside one file, a path stitched across files, and a bare pattern "
                "match differently (not dismissed).", "",
            ]
            lines += _table(["configuration", "kind", "real kept", "false removed"], kind_rows)

    # Where the labels and the analyzer disagree: the first thing to fix when authoring a benchmark.
    lines += ["", "## Ground truth and analyzer coverage", ""]
    never, filtered = coverage_gaps(base_run)
    lines.append(
        f"- Vulnerabilities the analyzer never reported: {len(never)}"
        + (" (" + ", ".join(f"`{c}`:{v}" for c, v in never) + "). No triage can recover these." if never else ".")
    )
    if filtered:
        lines.append(
            f"- Vulnerabilities reported only in paths the prefilter skips (tests, vendored code): {len(filtered)} ("
            + ", ".join(f"`{c}`:{v}" for c, v in filtered) + "). Rerun with `--no-prefilter` if those paths are the benchmark."
        )
    unl = unlabelled(base_run)
    lines.append(
        f"- Analyzer sites that match no label: {len(unl)}"
        + (". IRIS counts these as false positives; label them as vulnerabilities or decoys to sharpen the numbers." if unl else ".")
    )
    for cid, r in unl[:10]:
        lines.append(f"  - `{cid}` {r.summary} (rules: {', '.join(r.rules[:2])})")
    amb = ambiguous(base_run)
    lines.append(
        f"- Sites that match both a vulnerability and a decoy (counted as vulnerabilities): {len(amb)}"
        + (". Make the clauses more specific." if amb else ".")
    )
    for cid, r in amb[:10]:
        lines.append(f"  - `{cid}` {r.summary}: {', '.join(r.vulnerabilities)} / {', '.join(r.decoys)}")

    if not results.dry_run:
        lines += ["", "## What triage got wrong", ""]
        for run in runs:
            lost, kept_false = lost_real(run), surviving_false(run)
            lines += [f"### {run.config.name}", "", f"Real sites dismissed ({len(lost)}):"]
            lines += [_site_line(c, r) for c, r in lost[:8]] or ["- none"]
            lines += ["", f"False sites kept ({len(kept_false)}):"]
            lines += [_site_line(c, r) for c, r in kept_false[:8]] or ["- none"]
            if run.errors():
                lines += ["", f"{run.errors()} site(s) failed to be judged and count as not dismissed."]
            lines.append("")

    if results.repeats > 1 and not results.dry_run:
        lines += ["## Noise", "", f"Each configuration was run {results.repeats} times, sampling the model afresh each time.", ""]
        rows = []
        for config in results.configs():
            runs_c = results.runs_for(config)
            sites = {r.id for run in runs_c for r in run.records() if r.status != "prefiltered"}
            rows.append([config.name, f"{verdict_flips([run.records() for run in runs_c])}/{len(sites)}"])
        lines += _table(["configuration", "sites whose verdict changed between repeats"], rows)
        lines += ["", "If two configurations differ by no more than this noise, the difference is not evidence of anything."]
    return "\n".join(lines).rstrip() + "\n"


def render_console(results: EvalResults) -> str:
    """The comparison tables for the terminal."""
    out = [
        f"Benchmark {results.benchmark}: {len(results.cases)} case(s), "
        f"{sum(c['vulnerabilities'] for c in results.cases)} vulnerabilities, {sum(c['decoys'] for c in results.cases)} decoys"
    ]
    for policy in [BASELINE] if results.dry_run else ["not_dismissed", "confirmed"]:
        out += ["", POLICY_TITLES[policy]]
        out += _render(comparison_rows(results, policy), CONSOLE_COLUMNS, plain=True)
    return "\n".join(out)
