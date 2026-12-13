"""Run opengrep and turn its JSON output into Findings.

JSON is used as the single source of truth because it is the only format that carries
the enclosing function/class of each match (``--output-enclosing-context``, which is
experimental and only takes effect with ``--json`` on stdout). The taint path in that
JSON is a tagged union; `linearize_trace` flattens it into data-flow order.
"""

from __future__ import annotations

import hashlib
import json
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Sequence

from .models import Finding, Scope, Span, Step

# Never scan our own output or cache if they live inside the target.
_ALWAYS_EXCLUDE = ("smartgrep-out", ".smartgrep")
# Finds ``CWE-78`` inside the longer strings rules use, e.g. ``CWE-78: Improper Neutralization ...``.
_CWE_RE = re.compile(r"CWE-(\d+)", re.IGNORECASE)


class ScanError(RuntimeError):
    """Opengrep is missing, produced no usable output, or scanned nothing. Reported without a traceback."""


@dataclass
class ScanResult:
    """Parsed output of one opengrep run: its findings, its per-file errors and the raw JSON."""

    findings: list[Finding]
    errors: list[dict[str, Any]] = field(default_factory=list)
    raw: dict[str, Any] = field(default_factory=dict)


def find_opengrep(binary: str | None = None) -> str:
    """Path of the opengrep executable: `binary` if given, else ``opengrep`` from PATH.

    Raises `ScanError` if it cannot be found.
    """
    found = shutil.which(binary or "opengrep")
    if not found:
        raise ScanError(
            "opengrep was not found on PATH. Install it from https://github.com/opengrep/opengrep "
            "or pass --opengrep-bin."
        )
    return found


def opengrep_version(binary: str) -> str:
    """First line of ``opengrep --version`` (it goes into the report), or ``"unknown"`` if it cannot be run."""
    try:
        proc = subprocess.run([binary, "--version"], capture_output=True, text=True, check=False)
    except OSError:
        return "unknown"
    return proc.stdout.strip().splitlines()[0] if proc.stdout.strip() else "unknown"


def git_ignored_patterns(root: Path, *, limit: int = 2000) -> list[str]:
    """``--exclude`` patterns reproducing what git ignores under `root`.

    Opengrep run with ``--project-root`` treats the tree as having no version control and so
    stops honoring ``.gitignore``. Git can list what it ignores (collapsed to directories),
    and ``--exclude`` takes gitignore syntax, so the two compose. Returns [] when `root` is not
    in a git work tree, git is missing, or the list is implausibly long (scanning more is the
    safe direction for a security tool).
    """
    try:
        proc = subprocess.run(
            ["git", "ls-files", "--others", "--ignored", "--exclude-standard", "--directory", "-z"],
            cwd=root, capture_output=True, check=False,
        )
    except OSError:
        return []
    if proc.returncode != 0:
        return []
    entries = [e for e in proc.stdout.decode("utf-8", "surrogateescape").split("\0") if e]
    if len(entries) > limit:
        return []
    # Anchor each entry to `root` with a leading "/" and escape characters that gitignore syntax
    # treats as special, so a file literally named "a*b" is not turned into a glob.
    return ["/" + re.sub(r"([\\\[\]*?!#])", r"\\\1", e) for e in entries]


def build_command(
    binary: str,
    rule_dirs: Sequence[Path],
    target_arg: str,
    *,
    project_root: Path,
    excludes: Iterable[str] = (),
    includes: Iterable[str] = (),
    taint_intrafile: bool = True,
) -> list[str]:
    """The argument list for one ``opengrep scan``.

    ``--json`` with ``--output-enclosing-context`` gives each match the function or class around
    it, and ``--dataflow-traces`` its taint path. ``--taint-intrafile`` lets taint flow through
    the functions of one file. ``--disable-version-check`` skips a network call and ``-q`` keeps
    the run quiet. `target_arg` is relative to the directory opengrep is run in (`run_opengrep`).
    """
    # --experimental is required for --output-enclosing-context. With it, opengrep resolves
    # ignore rules relative to the enclosing *git* root, and when the scan path sits under a
    # default-ignored directory such as tests/, it silently scans nothing. Pinning the project
    # root to the scan root avoids that.
    cmd = [
        binary, "scan",
        "--json",
        "--experimental", "--project-root", str(project_root),
        "--output-enclosing-context",
        "--dataflow-traces",
        "--disable-version-check",
        "-q",
    ]
    if taint_intrafile:
        cmd.append("--taint-intrafile")
    for d in rule_dirs:
        cmd += ["--config", str(d)]
    for pattern in (*_ALWAYS_EXCLUDE, *excludes):
        cmd += ["--exclude", pattern]
    for pattern in includes:
        cmd += ["--include", pattern]
    cmd.append(target_arg)
    return cmd


def run_opengrep(
    target: Path,
    rule_dirs: Sequence[Path],
    *,
    binary: str | None = None,
    excludes: Iterable[str] = (),
    includes: Iterable[str] = (),
    taint_intrafile: bool = True,
) -> dict[str, Any]:
    """Run opengrep from inside `target` so that reported paths are target-relative.

    Returns opengrep's parsed JSON. The exit status is not checked: the JSON is the result, and
    only a run that printed none (a crash, an invalid rule file) raises `ScanError`.
    """
    exe = find_opengrep(binary)
    if target.is_dir():
        cwd, arg = target, "."
    else:
        cwd, arg = target.parent, target.name
    # Pinning the project root (see build_command) turns off .gitignore handling; put it back.
    cmd = build_command(
        exe, rule_dirs, arg, project_root=cwd,
        excludes=[*git_ignored_patterns(cwd), *excludes], includes=includes, taint_intrafile=taint_intrafile,
    )
    proc = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, check=False)
    try:
        return json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        tail = (proc.stderr or proc.stdout).strip()[-800:]
        raise ScanError(f"opengrep exited with status {proc.returncode} and no JSON output:\n{tail}") from exc


def scanned_file_count(raw: dict[str, Any]) -> int:
    """How many files opengrep says it scanned. 0 means nothing was looked at, not that the code is clean."""
    return len(raw.get("paths", {}).get("scanned", []))


# ---------------------------------------------------------------------------- parsing


def normalize_path(path: str) -> str:
    """Forward slashes and no leading ``./``, so paths from opengrep, git and benchmark labels compare equal."""
    p = Path(path).as_posix()
    return p[2:] if p.startswith("./") else p


def normalize_rule_id(check_id: str, prefixes: Sequence[str]) -> str:
    """`check_id` without the first of `prefixes` it starts with.

    Lets a caller strip a machine-specific prefix that the default engine puts in front of rule ids.
    """
    for prefix in prefixes:
        if prefix and check_id.startswith(prefix):
            return check_id[len(prefix):]
    return check_id


def extract_cwes(raw: Any) -> tuple[str, ...]:
    """CWE ids such as ``CWE-78`` from rule metadata (a string or list of long names)."""
    items = raw if isinstance(raw, (list, tuple)) else [raw]
    out: list[str] = []
    for item in items:
        for num in _CWE_RE.findall(str(item or "")):
            cwe = f"CWE-{int(num)}"
            if cwe not in out:
                out.append(cwe)
    return tuple(out)


def normalize_cwe(value: Any) -> str:
    """``78``, ``cwe-78`` and ``CWE-78: OS Command Injection`` all become ``CWE-78``."""
    m = re.match(r"^\s*(?:cwe)?[-_ ]?0*(\d+)\b", str(value), re.IGNORECASE)
    if not m:
        raise ValueError(f"not a CWE id: {value!r} (expected something like CWE-78)")
    return f"CWE-{int(m.group(1))}"


def _as_tuple(value: Any) -> tuple[str, ...]:
    """A metadata value that is missing, one string or a list, as a tuple of strings."""
    if not value:
        return ()
    if isinstance(value, str):
        return (value,)
    return tuple(str(v) for v in value)


def _span(loc: dict[str, Any]) -> Span:
    """A `Span` from opengrep's ``{"path": ..., "start": {"line", "col"}, "end": {...}}`` location."""
    start, end = loc["start"], loc["end"]
    return Span(
        normalize_path(loc["path"]),
        int(start["line"]), int(start.get("col", 0)),
        int(end["line"]), int(end.get("col", 0)),
    )


def _var_steps(variables: Iterable[dict[str, Any]]) -> list[Step]:
    """``var`` steps from opengrep's intermediate variables, each ``{"location": ..., "content": name}``."""
    return [Step("var", _span(v["location"]), v.get("content", "")) for v in variables]


def _walk(node: Any, *, side: str) -> list[Step]:
    """Flatten one end of a taint trace.

    ``["CliLoc", [loc, text]]`` is the endpoint itself. ``["CliCall", [[call_loc, name],
    variables, inner]]`` means the endpoint is reached through a call: for a sink the
    call comes first and the real sink is inside the callee; for a source the real
    source is inside the callee and the call site (where its value comes back) is last.
    """
    tag, payload = node
    if tag == "CliLoc":
        loc, text = payload
        return [Step(side, _span(loc), text)]  # type: ignore[arg-type]
    if tag == "CliCall":
        (call_loc, call_text), variables, inner = payload
        call = Step("call", _span(call_loc), call_text)
        if side == "sink":
            return [call, *_var_steps(variables), *_walk(inner, side="sink")]
        return [*_walk(inner, side="source"), *_var_steps(variables), call]
    raise ValueError(f"unknown dataflow node tag {tag!r}")


def linearize_trace(trace: dict[str, Any] | None) -> tuple[Step, ...]:
    """Ordered steps source -> ... -> sink, or () if there is no (or an unreadable) trace.

    An unreadable trace is not an error: the finding is then treated as a plain pattern match.
    """
    if not trace or not trace.get("taint_source") or not trace.get("taint_sink"):
        return ()
    try:
        steps = [
            *_walk(trace["taint_source"], side="source"),
            *_var_steps(trace.get("intermediate_vars") or []),
            *_walk(trace["taint_sink"], side="sink"),
        ]
    except (KeyError, TypeError, ValueError):
        return ()
    return tuple(steps)


def _scopes(raw: Any, path: str) -> tuple[Scope, ...]:
    """Scopes from a match's ``enclosing_context`` list; entries that are not well formed are skipped."""
    out: list[Scope] = []
    for item in raw or []:
        try:
            out.append(
                Scope(str(item["kind"]), str(item.get("name", "")),
                      int(item["start"]["line"]), int(item["end"]["line"]), path)
            )
        except (KeyError, TypeError, ValueError):
            continue
    return tuple(out)


def _bindings(raw: Any, path: str) -> dict[str, tuple[str, Span]]:
    """Metavariable bindings of a match: name -> (matched text, location)."""
    out: dict[str, tuple[str, Span]] = {}
    for name, b in (raw or {}).items():
        try:
            out[name] = (
                str(b.get("abstract_content", "")),
                Span(path, int(b["start"]["line"]), int(b["start"].get("col", 0)),
                     int(b["end"]["line"]), int(b["end"].get("col", 0))),
            )
        except (KeyError, TypeError, ValueError, AttributeError):
            continue
    return out


def parse_results(raw: dict[str, Any], *, id_prefixes: Sequence[str] = ()) -> list[Finding]:
    """The `Finding`s in opengrep's JSON, one per entry of ``results``, in the order opengrep gave them.

    A logged-out engine prints the placeholder ``requires login`` in place of a match's
    ``fingerprint`` and source ``lines``. Both are then treated as missing, and `Finding.uid` falls
    back to a hash of the rule, the location and the matched text, so findings stay distinguishable.
    """
    findings: list[Finding] = []
    for r in raw.get("results", []):
        extra = r.get("extra", {})
        meta = extra.get("metadata") or {}
        span = Span(
            normalize_path(r["path"]),
            int(r["start"]["line"]), int(r["start"].get("col", 0)),
            int(r["end"]["line"]), int(r["end"].get("col", 0)),
        )
        rule_id = normalize_rule_id(r["check_id"], id_prefixes)
        matched = extra.get("lines") or ""
        if matched == "requires login":
            matched = ""
        uid = extra.get("fingerprint") or ""
        if not uid or uid == "requires login":
            uid = hashlib.sha1(f"{rule_id}|{span}|{matched}".encode()).hexdigest()
        category = meta.get("category")
        confidence = meta.get("confidence")
        findings.append(
            Finding(
                uid=uid,
                rule_id=rule_id,
                message=" ".join(str(extra.get("message", "")).split()),
                severity=str(extra.get("severity", "INFO")).upper(),
                span=span,
                matched=matched,
                category=str(category) if category else None,
                cwe=extract_cwes(meta.get("cwe")),
                confidence=str(confidence).upper() if confidence else None,
                subcategory=_as_tuple(meta.get("subcategory")),
                scopes=_scopes(extra.get("enclosing_context"), span.path),
                trace=linearize_trace(extra.get("dataflow_trace")),
                bindings=_bindings(extra.get("metavars"), span.path),
                metadata=meta if isinstance(meta, dict) else {},
            )
        )
    return findings


def scan_errors(raw: dict[str, Any]) -> list[dict[str, Any]]:
    """Compact view of opengrep's per-file errors (parse failures, timeouts, ...)."""
    out: list[dict[str, Any]] = []
    for e in raw.get("errors", []):
        out.append(
            {
                "level": e.get("level"),
                "type": e.get("type") if isinstance(e.get("type"), str) else str(e.get("type")),
                "path": e.get("path"),
                "message": " ".join(str(e.get("message", "")).split())[:300],
            }
        )
    return out
