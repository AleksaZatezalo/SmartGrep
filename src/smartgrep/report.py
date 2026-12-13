"""Write findings.json, report.md and results.sarif.

Nothing is deleted. An LLM dismissal is an annotation: the finding stays in every output with
the verdict and the model's reason, and in SARIF it carries a suppression with status
``underReview`` (AI-suggested, awaiting a human). Findings skipped by the deterministic path
heuristic carry an ``accepted`` suppression because that is a configured policy.
"""

from __future__ import annotations

import json
from collections import Counter
from dataclasses import asdict
from pathlib import Path
from typing import Any

from . import __version__
from .models import Finding, Site, Step

SCHEMA_VERSION = 2  # of findings.json: bump it when the layout changes incompatibly
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
_LEVEL = {"ERROR": "error", "WARNING": "warning", "INFO": "note"}  # opengrep severity -> SARIF level


def bucket(site: Site) -> str:
    """Which section of the report a site belongs to.

    A triaged site goes by its verdict: ``likely_real``, ``needs_review`` or ``dismissed``. Any other
    site goes by its status: ``prefiltered``, ``not_triaged``, ``error`` (or ``pending``).
    """
    if site.status == "triaged" and site.assessment:
        return {
            "true_positive": "likely_real",
            "uncertain": "needs_review",
            "false_positive": "dismissed",
        }[site.assessment.verdict]
    return site.status  # prefiltered | not_triaged | error | pending


def counts(sites: list[Site]) -> dict[str, int]:
    """How many sites are in each bucket; every bucket is present, with 0 if it is empty."""
    c = Counter(bucket(s) for s in sites)
    return {
        k: c.get(k, 0)
        for k in ("likely_real", "needs_review", "dismissed", "prefiltered", "not_triaged", "error")
    }


def stitched_counts(sites: list[Site]) -> dict[str, int]:
    """``total`` stitched sites, and how many of them are in each bucket that occurs."""
    st = [s for s in sites if s.stitched]
    c = Counter(bucket(s) for s in st)
    return {"total": len(st), **{k: v for k, v in c.items()}}


# ------------------------------------------------------------------------ JSON


def _step_dict(s: Step) -> dict[str, Any]:
    """A step as it appears in findings.json."""
    return {"kind": s.kind, "path": s.span.path, "line": s.span.line, "text": s.text}


def _finding_dict(f: Finding) -> dict[str, Any]:
    """A member finding as it appears in findings.json (its trace is on the site, not repeated here)."""
    return {
        "uid": f.uid,
        "rule": f.rule_id,
        "severity": f.severity,
        "confidence": f.confidence,
        "cwe": list(f.cwe),
        "message": f.message,
        "line": f.span.line,
        "end_line": f.span.last_line,
        "stitched": f.stitched,
    }


def site_dict(site: Site) -> dict[str, Any]:
    """A site as it appears in findings.json: location, status, verdict, steps, call edges, findings."""
    a = site.assessment
    return {
        "id": site.id,
        "kind": site.kind,
        "path": site.path,
        "line": site.line,
        "end_line": site.end_line,
        "cwe": site.cwe,
        "severity": site.severity,
        "stitched": site.stitched,
        "bucket": bucket(site),
        "status": site.status,
        "reason": site.reason,
        "assessment": asdict(a) if a else None,
        "steps": [_step_dict(s) for s in site.steps],
        "edges": [
            {"call_index": e.call_index, "entry_index": e.entry_index, "callee": e.callee, "candidates": e.candidates}
            for e in site.edges
        ],
        "findings": [_finding_dict(f) for f in site.findings],
    }


def build_json(meta: dict[str, Any], sites: list[Site]) -> dict[str, Any]:
    """The findings.json document: the run's `meta` plus ``counts`` and ``stitched``, and every site."""
    return {
        "schema_version": SCHEMA_VERSION,
        "meta": {**meta, "counts": counts(sites), "stitched": stitched_counts(sites)},
        "sites": [site_dict(s) for s in sites],
    }


# -------------------------------------------------------------------- Markdown


def _loc(site: Site) -> str:
    """A site's location as a markdown code span."""
    return f"`{site.path}:{site.line}`"


def _path_summary(site: Site) -> str | None:
    """One line about a path (source, sink, step count, and the files a stitched path crosses); None for a pattern site."""
    steps = site.steps
    if not steps:
        return None
    src = next((s for s in steps if s.kind == "source"), steps[0])
    snk = next((s for s in reversed(steps) if s.kind == "sink"), steps[-1])
    text = f"source `{src.span.path}:{src.span.line}` → sink `{snk.span.path}:{snk.span.line}` ({len(steps)} steps)"
    if site.stitched:
        files = list(dict.fromkeys(s.span.path for s in steps))
        text += f", crossing {' → '.join(f'`{f}`' for f in files)}"
    return text


def _edge_table(site: Site) -> list[str]:
    """The model's answers for each call edge as a markdown table; no lines if there are none."""
    a = site.assessment
    if not a or not a.edges:
        return []
    rows = ["| Edge | Resolves to callee | Call site reachable | Taint preserved | Evidence |", "|---|---|---|---|---|"]
    for e in a.edges:
        callee = next((x.callee for i, x in enumerate(site.edges, 1) if i == e.edge), "")
        # A pipe or newline in the model's note would break the table.
        note = e.note.replace("|", "\\|").replace("\n", " ")
        rows.append(f"| {e.edge} `{callee}` | {e.resolves_to_callee} | {e.call_site_reachable} | {e.taint_preserved} | {note} |")
    return rows + [""]


def _site_block(site: Site, n: int) -> list[str]:
    """The markdown for site number `n` of a section: heading, facts, explanation, path, edges and rules."""
    a = site.assessment
    rules = sorted({f.rule_id for f in site.findings})
    meta_bits = [site.severity]
    if site.cwe:
        meta_bits.append(site.cwe)
    if site.stitched:
        meta_bits.append("stitched across files")
    if a:
        meta_bits.append(f"confidence {a.confidence}")
    out = [f"### {n}. {_loc(site)}", "", " · ".join(meta_bits), ""]
    if a:
        out += [a.explanation, ""]
        if a.neutralized_at_step:
            out += [f"Neutralized at step {a.neutralized_at_step}.", ""]
    path = _path_summary(site)
    if path:
        out += [f"Path: {path}", ""]
    out += _edge_table(site)
    out += ["Rules: " + ", ".join(f"`{r}`" for r in rules[:6]) + (" …" if len(rules) > 6 else ""), ""]
    return out


def render_markdown(meta: dict[str, Any], sites: list[Site]) -> str:
    """The report.md text: a summary, then the sections a reader should look at in order.

    Likely real and needs-review sites get a full block each. Dismissed sites are a table with the
    model's reason, so a wrong dismissal can be caught. Skipped, not triaged and error sites are
    one line each.
    """
    c = counts(sites)
    st = stitched_counts(sites)
    u = meta.get("usage", {})
    lines = [
        "# SmartGrep report",
        "",
        f"- Target: `{meta.get('target')}`",
        f"- Model: `{meta.get('model')}` (effort `{meta.get('effort')}`)" if meta.get("model") else "- Model: none (no triage)",
        f"- Rules: {meta.get('rules', {}).get('description', 'unknown')}",
        f"- Opengrep: {meta.get('opengrep')}",
        "",
        "## Summary",
        "",
        "| | Sites |",
        "|---|---:|",
        f"| Likely real | {c['likely_real']} |",
        f"| Needs human review | {c['needs_review']} |",
        f"| Dismissed by the LLM | {c['dismissed']} |",
        f"| Skipped before the LLM (path heuristic) | {c['prefiltered']} |",
        f"| Not triaged | {c['not_triaged']} |",
        f"| Errors | {c['error']} |",
        "",
        f"A site is one taint path, or one flagged location that has no path. "
        f"Stitched paths (joined across files by function name): {st['total']}"
        + (f", of which {st.get('likely_real', 0)} likely real" if st["total"] else "")
        + f". LLM calls: {u.get('calls', 0)}, cache hits: {u.get('cache_hits', 0)}, "
        f"propagated: {meta.get('propagated', 0)}, tokens in/out: {u.get('input_tokens', 0)}/{u.get('output_tokens', 0)}.",
        "",
        "LLM verdicts are advisory. Dismissed findings stay listed below with the reason so a wrong "
        "dismissal can be caught.",
        "",
    ]
    if meta.get("scan_errors"):
        lines += [f"Opengrep reported {meta['scan_errors']} scan errors (see `opengrep.json`).", ""]

    def section(title: str, key: str) -> None:
        group = [s for s in sites if bucket(s) == key]
        if not group:
            return
        lines.extend([f"## {title} ({len(group)})", ""])
        for i, s in enumerate(group, 1):
            lines.extend(_site_block(s, i))

    section("Likely real", "likely_real")
    section("Needs human review", "needs_review")

    dismissed = [s for s in sites if bucket(s) == "dismissed"]
    if dismissed:
        lines.extend([f"## Dismissed by the LLM ({len(dismissed)})", "", "| Location | CWE | Why |", "|---|---|---|"])
        for s in dismissed:
            why = (s.assessment.explanation if s.assessment else "").replace("|", "\\|").replace("\n", " ")
            tags = []
            if s.stitched:
                tags.append("stitched")
            if s.assessment and s.assessment.origin == "propagated":
                tags.append("propagated")
            tag = f" *({', '.join(tags)})*" if tags else ""
            lines.append(f"| {_loc(s)} | {s.cwe or ''} | {why}{tag} |")
        lines.append("")

    for title, key in (("Skipped before the LLM", "prefiltered"), ("Not triaged", "not_triaged"), ("Errors", "error")):
        group = [s for s in sites if bucket(s) == key]
        if group:
            lines.extend([f"## {title} ({len(group)})", ""])
            for s in group:
                lines.append(f"- {_loc(s)} ({s.cwe or s.findings[0].rule_id}): {s.reason}")
            lines.append("")
    return "\n".join(lines).rstrip() + "\n"


# ----------------------------------------------------------------------- SARIF


def _location(path: str, line: int, col: int, end_line: int, end_col: int, text: str | None = None) -> dict[str, Any]:
    """A SARIF ``location``. A column or end line of 0 (unknown) and a missing `text` are left out."""
    region: dict[str, Any] = {"startLine": line}
    if col:
        region["startColumn"] = col
    if end_line:
        region["endLine"] = end_line
    if end_col:
        region["endColumn"] = end_col
    loc: dict[str, Any] = {
        "physicalLocation": {
            "artifactLocation": {"uri": path, "uriBaseId": "%SRCROOT%"},
            "region": region,
        }
    }
    if text is not None:
        loc["message"] = {"text": text}
    return loc


def build_sarif(meta: dict[str, Any], sites: list[Site], target_uri: str) -> dict[str, Any]:
    """The results.sarif document (SARIF 2.1.0).

    There is one SARIF result per *finding*, not per site, so a path that three rules reported
    appears three times; each result carries the verdict of its site under ``properties.smartgrep``.
    A taint finding also gets a ``codeFlows`` entry for its steps. Dismissals are annotations, never
    deletions: a finding the model called a false positive gets a suppression with status
    ``underReview`` (suggested by a model, not yet agreed by a person), and one skipped by the path
    heuristic gets ``accepted`` (a configured policy). `target_uri` is the ``%SRCROOT%`` that every
    location is relative to.
    """
    rule_index: dict[str, int] = {}
    rules: list[dict[str, Any]] = []
    results: list[dict[str, Any]] = []

    for site in sites:
        a = site.assessment
        props: dict[str, Any] = {
            "site": site.id, "kind": site.kind, "bucket": bucket(site), "status": site.status,
            "stitched": site.stitched,
        }
        if a:
            props.update(
                verdict=a.verdict, confidence=a.confidence, explanation=a.explanation,
                origin=a.origin, model=a.model, neutralized_at_step=a.neutralized_at_step,
                edges=[asdict(e) for e in a.edges],
            )
        if site.reason:
            props["reason"] = site.reason

        suppressions: list[dict[str, Any]] = []
        if site.status == "prefiltered":
            suppressions.append(
                {"kind": "external", "status": "accepted", "justification": f"Skipped by SmartGrep: {site.reason}"}
            )
        elif a and a.verdict == "false_positive":
            suppressions.append(
                {"kind": "external", "status": "underReview", "justification": f"Dismissed by LLM triage: {a.explanation}"}
            )

        for f in site.findings:
            # Each rule is listed once in the driver, and results refer to it by its index.
            if f.rule_id not in rule_index:
                rule_index[f.rule_id] = len(rules)
                rules.append(
                    {
                        "id": f.rule_id,
                        "shortDescription": {"text": (f.message or f.rule_id)[:200]},
                        "defaultConfiguration": {"level": _LEVEL.get(f.severity, "warning")},
                        "properties": {"tags": ["security", *f.cwe]},
                    }
                )
            result: dict[str, Any] = {
                "ruleId": f.rule_id,
                "ruleIndex": rule_index[f.rule_id],
                "level": _LEVEL.get(f.severity, "warning"),
                "message": {"text": f.message or f.rule_id},
                "locations": [_location(f.path, f.span.line, f.span.col, f.span.end_line, f.span.end_col)],
                "fingerprints": {"matchBasedId/v1": f.uid},
                "properties": {"smartgrep": props},
            }
            if f.trace:
                result["codeFlows"] = [
                    {
                        "threadFlows": [
                            {
                                "locations": [
                                    {
                                        "location": _location(
                                            s.span.path, s.span.line, s.span.col, s.span.end_line, s.span.end_col,
                                            f"{s.kind}: {s.text}",
                                        )
                                    }
                                    for s in f.trace
                                ]
                            }
                        ]
                    }
                ]
            if suppressions:
                result["suppressions"] = suppressions
            results.append(result)

    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "SmartGrep",
                        "version": __version__,
                        "informationUri": "https://github.com/opengrep/opengrep",
                        "rules": rules,
                    }
                },
                "originalUriBaseIds": {"%SRCROOT%": {"uri": target_uri}},
                "results": results,
            }
        ],
    }


# ----------------------------------------------------------------------- write


def write_reports(out_dir: Path, meta: dict[str, Any], sites: list[Site]) -> None:
    """Write findings.json, report.md and results.sarif into `out_dir`, creating it if needed.

    `meta["target"]` must be set: it becomes the SARIF source root.
    """
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "findings.json").write_text(
        json.dumps(build_json(meta, sites), indent=2, ensure_ascii=False), encoding="utf-8"
    )
    (out_dir / "report.md").write_text(render_markdown(meta, sites), encoding="utf-8")
    target_uri = Path(meta["target"]).resolve().as_uri().rstrip("/") + "/"
    (out_dir / "results.sarif").write_text(
        json.dumps(build_sarif(meta, sites, target_uri), indent=2, ensure_ascii=False), encoding="utf-8"
    )
