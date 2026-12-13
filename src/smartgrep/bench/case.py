"""Benchmark cases: code, plus ground truth about which reported sites are real vulnerabilities.

A case is a directory of code and a list of *vulnerabilities* (what a good tool finds) and
*decoys* (code that looks dangerous but is not; what a good triage step dismisses). Both are
lists of *clauses*. A clause says which reported site it describes, and a site matches it if
every part that is given holds:

    {"source": "views.py:6-8", "sink": "helpers.py:5-7"}     the path starts in one region and ends in the other
    {"sink": "helpers.py:5-7", "site": "pattern"}             a location flagged without a taint path
    {"through": "app.py:10-16"}                               any step of the path is in the region (IRIS's
                                                              "passes through a patched method")

Labels are matched per path, not per location, on purpose. IRIS counts a path as real if it
passes through a fixed method, which is sound when the analyzer is. Stitched paths are not: a
false join from some other caller into a genuinely vulnerable function ends in that function
too, and would be counted as a hit. Matching the source and the sink separately avoids that.

A region is ``"path"``, ``"path:LINE"`` or ``"path:FIRST-LAST"`` (inclusive), or an object
``{"path": ..., "lines": [first, last]}``. Paths are relative to the case root.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Sequence

from ..scanner import normalize_cwe

# The kinds of site a clause can be limited to (its ``site`` key).
SITE_KINDS = ("any", "path", "stitched", "unstitched", "pattern")
# "path", "path:LINE" or "path:FIRST-LAST"; the path is matched lazily so the colon is not swallowed.
_REGION_RE = re.compile(r"^(?P<path>.+?)(?::(?P<first>\d+)(?:-(?P<last>\d+))?)?$")


class BenchmarkError(ValueError):
    """The benchmark files are malformed or disagree with the code. The message says where."""


@dataclass(frozen=True)
class Region:
    """Lines of one file: the whole file (`first` and `last` are None) or the inclusive range between them."""

    path: str
    first: int | None = None  # None: the whole file
    last: int | None = None

    def covers(self, path: str, first: int, last: int) -> bool:
        """Does a span of `path` (lines first..last) overlap this region?"""
        if path != self.path:
            return False
        if self.first is None or self.last is None:
            return True
        return first <= self.last and last >= self.first

    def __str__(self) -> str:
        if self.first is None:
            return self.path
        return f"{self.path}:{self.first}" + (f"-{self.last}" if self.last != self.first else "")


@dataclass(frozen=True)
class Clause:
    """One way to describe a site. It matches when every part that is given holds (see the module docstring)."""

    site: str = "any"  # one of SITE_KINDS
    source: Region | None = None
    sink: Region | None = None
    through: Region | None = None

    def describe(self) -> str:
        """The clause as text for messages, e.g. ``[stitched] source=a.py:1-3 sink=b.py:5``."""
        parts = [f"{k}={getattr(self, k)}" for k in ("source", "sink", "through") if getattr(self, k)]
        return (f"[{self.site}] " if self.site != "any" else "") + " ".join(parts)


@dataclass(frozen=True)
class Label:
    """A vulnerability or a decoy. A site belongs to it if any one of its clauses matches."""

    id: str  # unique within the case; it is what the reports and the metrics refer to
    clauses: tuple[Clause, ...]
    cwe: str | None = None
    description: str = ""  # a note for people (``description`` or ``why`` in the file); the model never sees it


@dataclass(frozen=True)
class Case:
    """A directory of code with its ground truth, as loaded from a ``case.json``."""

    id: str
    root: Path  # the directory that is scanned (the file's ``root``, resolved)
    vulnerabilities: tuple[Label, ...]
    decoys: tuple[Label, ...] = ()
    rules: tuple[Path, ...] = ()  # custom rules for this case; empty means the run's default
    excludes: tuple[str, ...] = ()  # patterns for opengrep's --exclude
    includes: tuple[str, ...] = ()  # patterns for opengrep's --include
    scope_cwes: tuple[str, ...] = ()  # only findings for these weaknesses count; empty means all
    description: str = ""
    language: str | None = None
    source: Path | None = None  # the case.json it came from


@dataclass(frozen=True)
class Benchmark:
    """A named list of cases."""

    name: str
    cases: tuple[Case, ...]
    description: str = ""
    source: Path | None = None  # the benchmark.json (or lone case.json) it came from

    def select(self, ids: Sequence[str]) -> "Benchmark":
        """This benchmark restricted to the cases named in `ids`; an unknown id raises `BenchmarkError`."""
        known = {c.id for c in self.cases}
        missing = [i for i in ids if i not in known]
        if missing:
            raise BenchmarkError(f"no such case: {', '.join(missing)} (cases: {', '.join(sorted(known))})")
        return Benchmark(self.name, tuple(c for c in self.cases if c.id in set(ids)), self.description, self.source)


# ------------------------------------------------------------------------- parsing


def _keys(obj: Any, allowed: set[str], required: set[str], where: str) -> Mapping[str, Any]:
    """`obj` if it is an object that has every key of `required` and none outside `allowed`.

    Anything else raises `BenchmarkError` naming `where`, so a typo in a key is an error, not
    silently ignored.
    """
    if not isinstance(obj, dict):
        raise BenchmarkError(f"{where}: expected an object, got {type(obj).__name__}")
    unknown = sorted(set(obj) - allowed)
    if unknown:
        raise BenchmarkError(f"{where}: unknown key {unknown[0]!r} (allowed: {', '.join(sorted(allowed))})")
    missing = sorted(required - set(obj))
    if missing:
        raise BenchmarkError(f"{where}: missing {', '.join(repr(m) for m in missing)}")
    return obj


def _norm_path(path: str) -> str:
    """Forward slashes and no leading ``./``, as `scanner.normalize_path` does for reported paths."""
    p = Path(path).as_posix()
    return p[2:] if p.startswith("./") else p


def parse_region(value: Any, where: str) -> Region:
    """A `Region` from a string (``path``, ``path:LINE``, ``path:FIRST-LAST``) or ``{"path", "lines"}``.

    Raises `BenchmarkError` for anything else, and for a range that is empty or starts before line 1.
    """
    if isinstance(value, str):
        m = _REGION_RE.match(value.strip())
        if not m:
            raise BenchmarkError(f"{where}: cannot read region {value!r}; use 'path', 'path:LINE' or 'path:FIRST-LAST'")
        first = int(m["first"]) if m["first"] else None
        last = int(m["last"]) if m["last"] else first
        path = m["path"]
    else:
        obj = _keys(value, {"path", "lines"}, {"path"}, where)
        path, first, last = obj["path"], None, None
        if "lines" in obj:
            lines = obj["lines"]
            if not (isinstance(lines, list) and len(lines) == 2 and all(isinstance(n, int) for n in lines)):
                raise BenchmarkError(f"{where}: 'lines' must be [first, last], got {lines!r}")
            first, last = lines
    if first is not None and last is not None and (first < 1 or last < first):
        raise BenchmarkError(f"{where}: invalid line range {first}-{last}")
    return Region(_norm_path(str(path)), first, last)


def parse_clause(obj: Any, where: str) -> Clause:
    """A `Clause` from its JSON object. It needs at least one of ``source``, ``sink`` and ``through``."""
    obj = _keys(obj, {"site", "source", "sink", "through"}, set(), where)
    site = obj.get("site", "any")
    if site not in SITE_KINDS:
        raise BenchmarkError(f"{where}: 'site' must be one of {', '.join(SITE_KINDS)}, got {site!r}")
    regions = {k: parse_region(obj[k], f"{where}.{k}") for k in ("source", "sink", "through") if k in obj}
    if not regions:
        raise BenchmarkError(f"{where}: a clause needs at least one of 'source', 'sink', 'through'")
    if "source" in regions and site in ("pattern",):
        raise BenchmarkError(f"{where}: a pattern site has no source; drop 'source' or 'site': 'pattern'")
    return Clause(site=site, **regions)


def _parse_labels(items: Any, kind: str, where: str, *, why_key: str) -> tuple[Label, ...]:
    """The labels of one list (``vulnerabilities`` or ``decoys``). `why_key` is the name of the note
    field: ``description`` for vulnerabilities, ``why`` for decoys. Ids must be unique in the list."""
    if not isinstance(items, list):
        raise BenchmarkError(f"{where}: {kind} must be a list")
    out: list[Label] = []
    for i, item in enumerate(items):
        w = f"{where}.{kind}[{i}]"
        obj = _keys(item, {"id", "cwe", why_key, "match"}, {"id", "match"}, w)
        match = obj["match"]
        if not isinstance(match, list) or not match:
            raise BenchmarkError(f"{w}: 'match' must be a non-empty list of clauses")
        out.append(
            Label(
                id=str(obj["id"]), cwe=obj.get("cwe"), description=str(obj.get(why_key, "")),
                clauses=tuple(parse_clause(c, f"{w}.match[{j}]") for j, c in enumerate(match)),
            )
        )
    ids = [label.id for label in out]
    dup = sorted({i for i in ids if ids.count(i) > 1})
    if dup:
        raise BenchmarkError(f"{where}: duplicate {kind} id {dup[0]!r}")
    return tuple(out)


def _regions(case: Case):
    """Every region in the case's labels, as ``(label, clause key, region)``."""
    for label in (*case.vulnerabilities, *case.decoys):
        for clause in label.clauses:
            for key in ("source", "sink", "through"):
                region = getattr(clause, key)
                if region is not None:
                    yield label, key, region


def check_against_files(case: Case) -> list[str]:
    """Problems between the ground truth and the code: missing files, line ranges past the end."""
    problems: list[str] = []
    lengths: dict[str, int | None] = {}
    for label, key, region in _regions(case):
        if region.path not in lengths:
            f = case.root / region.path
            lengths[region.path] = len(f.read_text(encoding="utf-8", errors="replace").splitlines()) if f.is_file() else None
        n = lengths[region.path]
        if n is None:
            problems.append(f"{case.id}: {label.id}.{key}: {region.path} does not exist under {case.root}")
        elif region.last is not None and region.last > n:
            problems.append(f"{case.id}: {label.id}.{key}: {region} runs past the end of the file ({n} lines)")
    return problems


def load_case(path: Path, *, check_files: bool = True) -> Case:
    """Load and validate one ``case.json``. Paths inside it are relative to the file.

    A case needs an ``id``, a ``root`` directory and at least one vulnerability (IRIS's recall is
    per vulnerable project). An id may not be both a vulnerability and a decoy. With `check_files`
    every labelled region is also checked against the code (a missing file, or a range past the end
    of one, is an error). Raises `BenchmarkError` for any problem.
    """
    path = path.resolve()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise BenchmarkError(f"{path}: cannot read case file: {exc}") from exc
    where = path.name
    obj = _keys(
        data,
        {"id", "description", "language", "root", "rules", "exclude", "include", "scope", "vulnerabilities", "decoys"},
        {"id", "root", "vulnerabilities"},
        where,
    )
    base = path.parent
    root = (base / obj["root"]).resolve()
    if not root.is_dir():
        raise BenchmarkError(f"{where}: root {obj['root']!r} is not a directory (looked in {root})")
    vulns = _parse_labels(obj["vulnerabilities"], "vulnerabilities", where, why_key="description")
    if not vulns:
        raise BenchmarkError(f"{where}: a case needs at least one vulnerability (IRIS's recall is per vulnerable project)")
    decoys = _parse_labels(obj.get("decoys", []), "decoys", where, why_key="why")
    overlap = sorted({v.id for v in vulns} & {d.id for d in decoys})
    if overlap:
        raise BenchmarkError(f"{where}: {overlap[0]!r} is both a vulnerability and a decoy")
    rules = tuple((base / r).resolve() for r in obj.get("rules", []))
    scope = _keys(obj.get("scope", {}), {"cwe"}, set(), f"{where}.scope")
    try:
        scope_cwes = tuple(dict.fromkeys(normalize_cwe(c) for c in scope.get("cwe", [])))
    except ValueError as exc:
        raise BenchmarkError(f"{where}.scope.cwe: {exc}") from exc
    case = Case(
        id=str(obj["id"]), root=root, vulnerabilities=vulns, decoys=decoys, rules=rules,
        excludes=tuple(obj.get("exclude", [])), includes=tuple(obj.get("include", [])), scope_cwes=scope_cwes,
        description=str(obj.get("description", "")), language=obj.get("language"), source=path,
    )
    missing_rules = [str(r) for r in rules if not r.exists()]
    if missing_rules:
        raise BenchmarkError(f"{where}: rules not found: {', '.join(missing_rules)}")
    if check_files:
        problems = check_against_files(case)
        if problems:
            raise BenchmarkError("\n".join(problems))
    return case


def load_benchmark(path: Path, *, check_files: bool = True) -> Benchmark:
    """Load ``benchmark.json``, a directory containing it, or a single ``case.json``."""
    path = path.resolve()
    if path.is_dir():
        only_a_case = not (path / "benchmark.json").exists() and (path / "case.json").exists()
        path = path / ("case.json" if only_a_case else "benchmark.json")
    if not path.exists():
        raise BenchmarkError(f"benchmark not found: {path}")
    if path.name != "benchmark.json":
        case = load_case(path, check_files=check_files)
        return Benchmark(case.id, (case,), case.description, path)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise BenchmarkError(f"{path}: cannot read benchmark: {exc}") from exc
    obj = _keys(data, {"name", "description", "cases"}, {"name", "cases"}, path.name)
    if not isinstance(obj["cases"], list) or not obj["cases"]:
        raise BenchmarkError(f"{path.name}: 'cases' must be a non-empty list of case.json paths")
    cases = tuple(load_case(path.parent / c, check_files=check_files) for c in obj["cases"])
    ids = [c.id for c in cases]
    dup = sorted({i for i in ids if ids.count(i) > 1})
    if dup:
        raise BenchmarkError(f"{path.name}: duplicate case id {dup[0]!r}")
    return Benchmark(str(obj["name"]), cases, str(obj.get("description", "")), path)
