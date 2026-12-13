"""The stages that turn a directory into triaged sites, shared by ``scan`` and ``eval``.

The stages are split where their cost and inputs differ, because a benchmark runs the same code
many times with only the model settings changing:

* `resolve_rules` and `scan` run opengrep. They are slow (seconds to minutes) and depend on the
  code and the rules, not on any LLM setting. Their result, `Scanned`, is plain data that the
  benchmark caches on disk.
* `assemble_findings` and `make_sites` are cheap and deterministic. They turn a `Scanned` into
  sites with prompts, and are where the context options (how much code the model sees) apply.
* Triage itself lives in `triage.run_triage`.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Sequence

from .context import ContextOptions, SourceReader, build_prompt
from .languages import detect_rulesets, inspect_target
from .models import Finding, Site
from .prefilter import build_sites, scope_drop_reason
from .rules import checkout_head, select_rule_dirs, stage_rules, sync_rules
from .scanner import (
    ScanError, find_opengrep, normalize_cwe, opengrep_version, parse_results, run_opengrep, scanned_file_count,
)
from .stitch import stitch

Log = Callable[[str], None]  # receives one human-readable progress line


class PipelineError(Exception):
    """A problem the user can fix (bad rules directory, nothing to scan); reported without a traceback."""


@dataclass(frozen=True)
class ScanSettings:
    """What to look for. Everything here changes the scan or the set of findings; none of it is an LLM setting."""

    categories: frozenset[str] | None = frozenset({"security"})  # rule categories to keep; None keeps all
    min_severity: str | None = None  # findings below this severity are dropped
    cwes: frozenset[str] | None = None  # e.g. {"CWE-78"}; None means every weakness
    prefilter: bool = True  # mark findings in test, vendored and minified files as skipped
    stitch: bool = True  # look for taint paths that cross files
    taint_intrafile: bool = True  # opengrep's intra-file inter-procedural taint analysis
    excludes: tuple[str, ...] = ()  # patterns for opengrep's --exclude
    includes: tuple[str, ...] = ()  # patterns for opengrep's --include


def parse_categories(values: Sequence[str] | None) -> frozenset[str] | None:
    """``--category`` values to a set, ``None`` meaning every category."""
    wanted = {c.lower() for c in (values or ["security"])}
    return None if "all" in wanted else frozenset(wanted)


def parse_cwes(values: Sequence[str] | None) -> frozenset[str] | None:
    """``--cwe`` values to a set, ``None`` meaning no restriction.

    Raises `PipelineError` for a value that is not a CWE id.
    """
    try:
        return frozenset(normalize_cwe(v) for v in values) if values else None
    except ValueError as exc:
        raise PipelineError(str(exc)) from exc


# ---------------------------------------------------------------------------------- rules


def rules_checkout(state: Path) -> Path:
    """Where the opengrep-rules checkout lives inside the state directory."""
    return state / "rules" / "opengrep-rules"


def content_key(dirs: Sequence[Path]) -> str:
    """Hash of the rule files' names, sizes and mtimes, so edited custom rules are re-staged."""
    h = hashlib.sha1()
    for d in dirs:
        files = [d] if d.is_file() else sorted(p for p in d.rglob("*") if p.suffix in (".yaml", ".yml"))
        for p in files:
            st = p.stat()
            h.update(f"{p}|{st.st_size}|{st.st_mtime_ns}".encode())
    return "custom-" + h.hexdigest()[:12]


@dataclass
class RuleSet:
    """The rules chosen for a scan, as authored and as staged (`rules.stage_rules`)."""

    source_dirs: list[Path]  # the rule files as authored (the stitcher reads taint rules from here)
    staged_dirs: list[Path]  # copies with unique ids, which is what opengrep is given
    meta: dict[str, Any]  # where the rules came from; ``description`` is the line the reports show
    key: str  # identifies the content (pack commit or hash of custom files); part of the scan cache key


def resolve_rules(
    *,
    rules_dirs: Sequence[Path] | None,
    langs: Sequence[str] | None,
    target: Path,
    state: Path,
    log: Log = lambda _m: None,
) -> RuleSet:
    """Pick the rules for `target` (custom directories, or the pinned opengrep-rules) and stage them.

    Custom `rules_dirs` are used as given. Otherwise the pack is fetched into `state` if it is not
    there yet, and the directories to use are `langs` if given, else those detected from `target`.
    Raises `PipelineError` if a custom directory is missing or no pack directory matches.
    """
    if rules_dirs:
        dirs = [Path(d).resolve() for d in rules_dirs]
        missing = [str(d) for d in dirs if not d.exists()]
        if missing:
            raise PipelineError(f"rules directory not found: {', '.join(missing)}")
        meta = {"source": "custom", "dirs": [str(d) for d in dirs], "description": "custom: " + ", ".join(d.name for d in dirs)}
        key = content_key(dirs)
    else:
        root = sync_rules(rules_checkout(state), log=log)
        rulesets = set(langs) if langs else detect_rulesets(target)
        dirs = select_rule_dirs(root, rulesets)
        if not dirs:
            raise PipelineError("no matching rule directories found")
        commit = checkout_head(root) or "unknown"
        names = [d.name for d in dirs]
        meta = {
            "source": "opengrep-rules", "commit": commit, "dirs": names,
            "description": f"opengrep-rules @ {commit[:8]} ({', '.join(names)})",
        }
        key = commit[:12]
    staged = stage_rules(dirs, state / "rules-staged", key=key, log=log)
    return RuleSet(dirs, staged, meta, key)


# ---------------------------------------------------------------------------------- scan


@dataclass
class Scanned:
    """The result of the slow part: raw opengrep output, plain data that can be cached as JSON."""

    raw: dict[str, Any]  # opengrep's JSON for the scan
    bridge: dict[str, Any] | None = None  # raw output of the bridge scan, if stitching ran
    stitch_info: dict[str, Any] = field(default_factory=dict)  # counters from `stitch.stitch`
    opengrep: str = "unknown"  # opengrep's version
    rules_meta: dict[str, Any] = field(default_factory=dict)  # `RuleSet.meta`


def scan_root(target: Path) -> Path:
    """The directory that reported paths are relative to: the target, or the folder of a single file."""
    return target if target.is_dir() else target.parent


def _in_scope(findings: Sequence[Finding], settings: ScanSettings) -> list[Finding]:
    """The findings that pass the category, severity and CWE scope; only these are stitched."""
    return [f for f in findings if not scope_drop_reason(f, settings.categories, settings.min_severity, settings.cwes)]


def scan(
    target: Path,
    rules: RuleSet,
    settings: ScanSettings,
    *,
    out_dir: Path,
    binary: str | None = None,
    log: Log = lambda _m: None,
) -> Scanned:
    """Run opengrep, and the bridge scan for stitching if `settings.stitch`.

    `out_dir` receives the generated bridge rules and the raw bridge output. Raises `ScanError` if
    opengrep scanned no file although `target` has source files.
    """
    raw = run_opengrep(
        target, rules.staged_dirs, binary=binary, excludes=settings.excludes, includes=settings.includes,
        taint_intrafile=settings.taint_intrafile,
    )
    # A scan that touched no files must never be mistaken for a clean result.
    _, candidates = inspect_target(target)
    if candidates and scanned_file_count(raw) == 0:
        raise ScanError(
            f"opengrep scanned 0 files although {target} has {candidates} source files. "
            "Check .semgrepignore, --exclude and the opengrep version."
        )
    scanned = Scanned(raw=raw, opengrep=opengrep_version(binary or "opengrep"), rules_meta=rules.meta)
    if settings.stitch:
        out_dir.mkdir(parents=True, exist_ok=True)
        result = stitch(
            _in_scope(parse_results(raw), settings), target=target, rule_dirs=rules.source_dirs, out_dir=out_dir,
            binary=find_opengrep(binary), excludes=settings.excludes, includes=settings.includes,
            taint_intrafile=settings.taint_intrafile, log=log,
        )
        scanned.bridge, scanned.stitch_info = result.raw, result.info
    return scanned


def assemble_findings(scanned: Scanned, settings: ScanSettings, *, target: Path) -> tuple[list[Finding], dict[str, Any]]:
    """All findings (opengrep's, plus stitched paths if enabled) and what stitching did.

    Stitching is re-assembled offline from the saved bridge scan, so this is cheap and does not
    need opengrep.
    """
    findings = parse_results(scanned.raw)
    if not settings.stitch or scanned.bridge is None:
        return findings, {"enabled": False}
    result = stitch(
        _in_scope(findings, settings), target=target, rule_dirs=[], out_dir=Path("."), binary="",
        saved_bridge=scanned.bridge,
    )
    info = {"enabled": True, **result.info, "bridge_rules": scanned.stitch_info.get("bridge_rules", 0)}
    return findings + result.findings, info


def make_sites(
    findings: Sequence[Finding], target: Path, settings: ScanSettings, context: ContextOptions = ContextOptions()
) -> tuple[list[Site], dict[str, int]]:
    """Group into paths, apply the prefilter, and build each pending site's prompt.

    Returns the sites in priority order and the counts of findings dropped by the scope filters.
    """
    sites, dropped = build_sites(
        list(findings), categories=settings.categories, min_severity=settings.min_severity, cwes=settings.cwes,
        prefilter=settings.prefilter,
    )
    reader = SourceReader(scan_root(target))
    # Function and class ranges from every finding, so an excerpt for one site can use the
    # signatures and stop at the edges of functions that only other sites flagged.
    known_scopes = list(dict.fromkeys(sc for f in findings for sc in f.scopes))
    for site in sites:
        if site.status == "pending":
            site.prompt = build_prompt(site, reader, context, known_scopes=known_scopes)
    return sites, dropped
