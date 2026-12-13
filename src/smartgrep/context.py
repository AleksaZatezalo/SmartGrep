"""Build the triage prompt for a site (IRIS "contextual analysis" input).

For a taint path the model gets the path as numbered steps, then the code around *every* step
(not only the source and the sink), with each flagged line labelled by its step number. Stitched
paths additionally get one block per call edge, because the join between the two halves is
the least reliable part of the path. Sites without a path get a single excerpt.

IRIS itself shows only the source and sink and one line per intermediate step, and its paper
found that too much context lowers accuracy. Showing every step is a deliberate deviation, so
excerpts stay small: windows of about five lines, merged where they touch, shrunk to fit a
per-file budget, and whole functions only when they are short.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Sequence

from .languages import fence_language
from .models import Finding, Scope, Site, Span, Step
from .prompts import cwe_hint


@dataclass(frozen=True)
class ContextOptions:
    """How much code and text goes into a prompt.

    `context_lines` and `whole_function_lines` are the two a user tunes (``--context-lines`` and
    ``--whole-function-lines``). The others are limits that keep a prompt a sensible size.
    """

    context_lines: int = 5  # lines of code shown above and below each marked line
    max_steps: int = 40  # distinct step locations that are listed and excerpted
    max_excerpt_lines: int = 80  # per file
    max_line_chars: int = 220  # a longer line is cut, with an ellipsis
    max_rules: int = 5  # rule groups listed under "Flagged by"
    max_message_chars: int = 400  # per rule message
    max_mentions: int = 5  # lines listed per name when checking a stitched call edge
    # Deviation from IRIS (a fixed window): when the enclosing function is this short, show
    # all of it, so a guard well above a step is not cut off. 0 disables.
    whole_function_lines: int = 40


class SourceReader:
    """Reads files under `root`, refusing anything that resolves outside it.

    Paths are the target-relative ones opengrep reports. Each file is read once and remembered; one
    that cannot be read is remembered as None. A path that leaves `root` (``..``, an absolute path,
    a symlink) is refused, so a crafted or stale scan result cannot make the tool read files outside
    the scanned tree and send them to the model.
    """

    def __init__(self, root: Path):
        self.root = root.resolve()
        self._cache: dict[str, list[str] | None] = {}

    def lines(self, path: str) -> list[str] | None:
        """The lines of `path` without their line endings, or None if it cannot be read."""
        if path not in self._cache:
            self._cache[path] = self._read(path)
        return self._cache[path]

    def _read(self, path: str) -> list[str] | None:
        """Read one file, replacing undecodable bytes. None if it is missing or outside `root`."""
        try:
            full = (self.root / path).resolve()
            if not full.is_relative_to(self.root):
                return None
            return full.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            return None

    def line(self, path: str, number: int) -> str | None:
        """Line `number` (1-based) of `path`, or None if the file or the line does not exist."""
        lines = self.lines(path)
        if lines is None or not 1 <= number <= len(lines):
            return None
        return lines[number - 1]

    def mentions(self, path: str, name: str, *, skip_line: int | None = None, limit: int = 5) -> list[tuple[int, str]]:
        """Lines of `path` that mention `name` as a whole word (imports, aliases, other calls).

        Returns at most `limit` ``(line number, text)`` pairs, leaving out `skip_line`. ``$`` counts
        as a word character, as in JavaScript and PHP identifiers.
        """
        pattern = re.compile(r"(?<![\w$])" + re.escape(name) + r"(?![\w$])")
        out: list[tuple[int, str]] = []
        for number, text in enumerate(self.lines(path) or [], 1):
            if number != skip_line and pattern.search(text):
                out.append((number, text))
                if len(out) >= limit:
                    break
        return out


Mark = tuple[int, int, str]  # first line, last line, label


def _clip(text: str, limit: int) -> str:
    """`text` without trailing whitespace, cut to `limit` characters with a closing ellipsis."""
    text = text.rstrip()
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _innermost(scopes: Sequence[Scope], kind: str, first: int, last: int) -> Scope | None:
    """The smallest scope of `kind` that contains lines `first` to `last`."""
    best: Scope | None = None
    for sc in scopes:
        if sc.kind == kind and sc.start_line <= first and last <= sc.end_line:
            if best is None or (sc.end_line - sc.start_line) < (best.end_line - best.start_line):
                best = sc
    return best


def _select(n: int, marks: Sequence[Mark], scopes: Sequence[Scope], ctx: int, whole: int) -> tuple[list[int], int]:
    """Lines to show for the marks, and the last line any mark's function extends to.

    `n` is the number of lines in the file, `ctx` the window around a mark and `whole` the length
    up to which an enclosing function is shown in full. For each mark:

    * Inside a function of at most `whole` lines, the whole function is shown.
    * Otherwise a window of `ctx` lines either side, kept inside the function. With no known
      function around the mark, the window is also stopped at the end of the nearest known
      function above it and the start of the nearest one below, so it never runs into another.
    * If the window starts below the function's first line, that signature line is added, and
      likewise the enclosing class's first line, so the model can see where it is.

    The second value is where the function ends (the end of the file if there is none), so the
    caller can tell whether lines of that function were left out after the last one shown.
    """
    wanted: set[int] = set()
    heads: set[int] = set()
    tail = 0
    for m_first, m_last, _ in marks:
        # Clamp the mark into the file: a stale scan can point past its end.
        m_first = max(1, min(m_first, n))
        m_last = max(m_first, min(m_last, n))
        fn = _innermost(scopes, "function", m_first, m_last)
        cls = _innermost(scopes, "class", m_first, m_last)
        lo, hi = (max(1, fn.start_line), min(n, fn.end_line)) if fn else (1, n)
        if fn and 0 < hi - lo + 1 <= whole:
            a, b = lo, hi
        else:
            a, b = max(lo, m_first - ctx), min(hi, m_last + ctx)
            if fn is None:
                # Opengrep only reports the scope of functions that have findings. Even so,
                # a window must not run into a different function that is known.
                for sc in scopes:
                    if sc.kind != "function":
                        continue
                    if sc.end_line < m_first:
                        a = max(a, sc.end_line + 1)
                    elif sc.start_line > m_last:
                        b = min(b, sc.start_line - 1)
        wanted.update(range(a, b + 1))
        tail = max(tail, hi)
        if fn and fn.start_line < a:
            heads.add(max(1, fn.start_line))
        if cls and cls.start_line < a and (fn is None or cls.start_line < fn.start_line):
            heads.add(cls.start_line)
    return sorted(wanted | heads), tail


def render_excerpt(lines: Sequence[str], marks: Sequence[Mark], scopes: Sequence[Scope], opts: ContextOptions) -> str:
    """Numbered excerpt around every marked range, clipped to the enclosing functions.

    The enclosing class and function signature lines are included (as in IRIS) so the model
    knows where it is, with ``...`` for skipped lines. If the result would exceed the per-file
    budget the windows shrink step by step before anything is dropped.

    Each line reads ``<number> | <code>``, and a marked line ends with ``<-- <label>``; a line that
    belongs to several marks lists all their labels. A gap between shown lines, or after the last
    one when the function goes on, is a bare ``...``.
    """
    n = len(lines)
    marks = sorted(marks)
    shown: list[int] = []
    tail = n
    # Try the requested window; if the excerpt is over budget, give up whole functions, then shrink
    # the window to 3, 2, 1 and 0 lines.
    for ctx, whole in (
        (opts.context_lines, opts.whole_function_lines), (opts.context_lines, 0), (3, 0), (2, 0), (1, 0), (0, 0),
    ):
        shown, tail = _select(n, marks, scopes, ctx, whole)
        if len(shown) <= opts.max_excerpt_lines:
            break
    else:
        # Even the marked lines alone are over budget (the `for` found no setting that fits):
        # keep the first of them.
        marked = sorted({ln for a, b, _ in marks for ln in range(max(1, a), min(n, b) + 1)})
        shown = marked[: opts.max_excerpt_lines]

    labels: dict[int, list[str]] = {}
    for m_first, m_last, label in marks:
        for ln in range(m_first, m_last + 1):
            bucket = labels.setdefault(ln, [])
            if label not in bucket:
                bucket.append(label)

    width = len(str(max(shown))) if shown else 1
    out: list[str] = []
    prev: int | None = None
    for ln in shown:
        if prev is not None and ln != prev + 1:
            out.append(f"{'':>{width}}   ...")
        text = _clip(lines[ln - 1], opts.max_line_chars) if 1 <= ln <= n else ""
        tag = f"   <-- {' / '.join(labels[ln])}" if ln in labels else ""
        out.append(f"{ln:>{width}} | {text}{tag}")
        prev = ln
    # Close with a gap marker if the function goes on after the last line shown (blank lines don't count).
    if shown and shown[-1] < tail and any(t.strip() for t in lines[shown[-1] : tail]):
        out.append(f"{'':>{width}}   ...")
    return "\n".join(out)


def _fenced(text: str, lang: str) -> str:
    """`text` in a markdown code fence, with enough backticks that `text` cannot close it early."""
    ticks = "```"
    while ticks in text:
        ticks += "`"
    return f"{ticks}{lang}\n{text}\n{ticks}"


# ------------------------------------------------------------------ steps of a path

# How a step's role is written in the prompt (a plain variable is "FLOW").
_KIND_NAME = {"source": "SOURCE", "sink": "SINK", "entry": "ENTRY", "call": "CALL", "var": "FLOW"}
# When several steps share a line, the one with the highest priority names it. Steps of priority 3
# and above survive thinning in `display_steps`: they carry the path's structure.
_PRIORITY = {"source": 5, "sink": 5, "entry": 4, "call": 3, "var": 1}


@dataclass
class Shown:
    """One displayed step: every original step on the same line collapses into it."""

    n: int  # its number in the prompt, from 1
    kind: str  # the strongest role on the line; `kinds` has all of them
    span: Span
    text: str
    indices: list[int]  # positions in `Site.steps` of the steps merged into this one
    kinds: list[str]

    @property
    def role(self) -> str:
        """All roles on this line, e.g. ``SOURCE / CALL`` when a call takes the source as its argument."""
        roles = [k for k in self.kinds if k != "var"] or ["var"]
        return " / ".join(_KIND_NAME[k] for k in roles)


def display_steps(steps: Sequence[Step], limit: int) -> tuple[list[Shown], dict[int, int]]:
    """Distinct step locations in path order, numbered from 1, and original index -> number.

    Over the limit, sources, sinks, calls and entries are always kept (they carry the path's
    structure and the sanitizers hide in calls); the rest are thinned evenly.
    """
    # One display step per (file, line), in the order the path first reaches it.
    groups: dict[tuple[str, int], Shown] = {}
    for i, s in enumerate(steps):
        key = (s.span.path, s.span.line)
        g = groups.get(key)
        if g is None:
            groups[key] = Shown(0, s.kind, s.span, s.text, [i], [s.kind])
        else:
            g.indices.append(i)
            if s.kind not in g.kinds:
                g.kinds.append(s.kind)
            if _PRIORITY[s.kind] > _PRIORITY[g.kind]:
                g.kind, g.text = s.kind, s.text
    shown = list(groups.values())
    if len(shown) > limit:
        must = [g for g in shown if _PRIORITY[g.kind] >= 3]
        rest = [g for g in shown if _PRIORITY[g.kind] < 3]
        room = max(0, limit - len(must))
        keep = {id(g) for g in must}
        if room and rest:
            # Pick `room` of the plain flow steps at an even stride along the path.
            stride = len(rest) / room
            keep |= {id(rest[int(i * stride)]) for i in range(min(room, len(rest)))}
        shown = [g for g in shown if id(g) in keep]
    index_to_n: dict[int, int] = {}
    for n, g in enumerate(shown, 1):
        g.n = n
        for i in g.indices:
            index_to_n[i] = n
    return shown, index_to_n


def _mark_label(g: Shown, edge_of: dict[int, int]) -> str:
    """The label beside a marked line: its step number, then its role (and its call edge, if it has one)."""
    edge = edge_of.get(g.n)
    suffix = f" (edge {edge})" if edge else ""
    return f"{g.n}" if g.role == "FLOW" else f"{g.n} {g.role}{suffix}"


def _steps_text(shown: Sequence[Shown], reader: SourceReader, opts: ContextOptions) -> str:
    """The numbered step list: role, location and the code on that line (one line, clipped).

    The step's own text stands in when the file cannot be read.
    """
    rows = []
    for g in shown:
        code = reader.line(g.span.path, g.span.line)
        code = _clip(" ".join(code.split()), 140) if code else g.text
        rows.append(f"{g.n}. {g.role} {g.span.path}:{g.span.line}  {code}")
    return "\n".join(rows)


def _code_around_steps(
    shown: Sequence[Shown], scopes: Sequence[Scope], edge_of: dict[int, int], reader: SourceReader, opts: ContextOptions
) -> str:
    """One ``### <file>`` block per file the path visits, each an excerpt around that file's steps."""
    by_file: dict[str, list[Shown]] = {}
    for g in shown:
        by_file.setdefault(g.span.path, []).append(g)
    blocks = []
    for path, group in by_file.items():
        lines = reader.lines(path)
        head = f"### {path}"
        if lines is None:
            blocks.append(f"{head}\n(source for {path} is not available)")
            continue
        marks = [(g.span.line, g.span.last_line, _mark_label(g, edge_of)) for g in group]
        file_scopes = [sc for sc in scopes if sc.path in ("", path)]
        blocks.append(f"{head}\n{_fenced(render_excerpt(lines, marks, file_scopes, opts), fence_language(path))}")
    return "\n\n".join(blocks)


def _edges_text(site: Site, index_to_n: dict[int, int], reader: SourceReader, opts: ContextOptions) -> str:
    """The ``Call edges`` section of a stitched path, which gives the model what it needs to check each join.

    For every edge: the two steps it joins, a reminder that only the function name ties them
    together, and the cheapest evidence for or against the join, which is where else the caller's
    file mentions the callee's name and the callee's file name (its module).
    """
    steps = site.steps
    out = ["## Call edges (verify each one)"]
    for i, e in enumerate(site.edges, 1):
        call, entry = steps[e.call_index], steps[e.entry_index]
        out.append(
            f"Edge {i}: step {index_to_n.get(e.call_index, '?')} (CALL `{e.callee}` at "
            f"{call.span.path}:{call.span.line}) -> step {index_to_n.get(e.entry_index, '?')} "
            f"(ENTRY: `{e.callee}` defined at {entry.span.path}:{entry.span.line})"
        )
        same = "1 flagged definition has" if e.candidates == 1 else f"{e.candidates} flagged definitions have"
        out.append(
            f"  The two halves were joined by function name only; {same} this name. "
            "Nothing else ties the call to the definition."
        )
        found = reader.mentions(call.span.path, e.callee, skip_line=call.span.line, limit=opts.max_mentions)
        if found:
            out.append(f"  Other mentions of `{e.callee}` in {call.span.path}:")
            out.extend(f"    {ln}: {_clip(' '.join(text.split()), 140)}" for ln, text in found)
        else:
            out.append(f"  `{e.callee}` appears only at the call in {call.span.path}; look at the call expression itself for the module or receiver.")
        # The callee's file name is usually how its module is imported (Python, JS/TS, Ruby,
        # PHP, Rust, Java), so mentions of it are the best cheap evidence for or against the join.
        stem = Path(entry.span.path).stem
        if len(stem) >= 3 and stem != e.callee:
            listed = {ln for ln, _ in found}
            module = [
                (ln, text) for ln, text in reader.mentions(call.span.path, stem, skip_line=call.span.line, limit=opts.max_mentions)
                if ln not in listed
            ]
            if module:
                out.append(f"  Mentions of `{stem}` (the callee's file name) in {call.span.path}:")
                out.extend(f"    {ln}: {_clip(' '.join(text.split()), 140)}" for ln, text in module)
            else:
                out.append(f"  `{stem}` (the callee's file name) is not mentioned in {call.span.path}.")
    return "\n".join(out)


# --------------------------------------------------------------------------- prompt


def _rules_section(site: Site, opts: ContextOptions) -> str:
    """The rules that fired. Rules that say the same thing (several pack rules flag one call, and
    stitched findings from different origin rules share a message) are listed together."""
    by_rule: dict[str, Finding] = {}
    for f in sorted(site.findings, key=lambda f: (-f.severity_rank, -f.confidence_rank, f.rule_id)):
        by_rule.setdefault(f.rule_id, f)
    groups: dict[tuple, list[Finding]] = {}
    for f in by_rule.values():
        kind = "stitched" if f.stitched else "taint-mode" if f.trace else "pattern"
        groups.setdefault((f.message, f.severity, f.confidence, f.cwe, f.subcategory, kind), []).append(f)

    n_rules = len(by_rule)
    lines = [f"Flagged by {n_rules} rule{'s' if n_rules != 1 else ''}:"]
    shown = list(groups.items())[: opts.max_rules]
    for i, ((message, severity, confidence, cwe, sub, kind), rules) in enumerate(shown, 1):
        bits = [f"severity {severity}"]
        if confidence:
            bits.append(f"confidence {confidence}")
        bits.extend(cwe)
        if sub:
            bits.append("/".join(sub))
        bits.append(kind)
        names = ", ".join(f.rule_id for f in rules[:3]) + (f" (+{len(rules) - 3} more)" if len(rules) > 3 else "")
        lines.append(f"{i}. {names} ({', '.join(bits)})")
        if message:
            lines.append(f"   {_clip(message, opts.max_message_chars)}")
    if len(groups) > opts.max_rules:
        lines.append(f"(+{len(groups) - opts.max_rules} more rule groups)")
    return "\n".join(lines)


def _flagged_section(site: Site, reader: SourceReader, opts: ContextOptions, known: Sequence[Scope]) -> str:
    """The ``Flagged code`` section of a site without a path: one excerpt around the flagged lines."""
    lines = reader.lines(site.path)
    out = ["## Flagged code"]
    if lines is None:
        out.append(f"(source for {site.path} is not available)")
        return "\n".join(out)
    scopes = [sc for sc in (*(sc for f in site.findings for sc in f.scopes), *known) if sc.path in ("", site.path)]
    marks = [(site.line, site.end_line, "FLAGGED")]
    out.append(_fenced(render_excerpt(lines, marks, scopes, opts), fence_language(site.path)))
    return "\n".join(out)


def _path_sections(site: Site, reader: SourceReader, opts: ContextOptions, known: Sequence[Scope]) -> list[str]:
    """The ``Path`` and ``Code around every step`` sections, plus ``Call edges`` for a stitched path."""
    shown, index_to_n = display_steps(site.steps, opts.max_steps)
    # Which displayed steps belong to which call edge, so their marked lines can say "(edge N)".
    edge_of: dict[int, int] = {}
    for i, e in enumerate(site.edges, 1):
        edge_of[index_to_n.get(e.call_index, -1)] = i
        edge_of[index_to_n.get(e.entry_index, -1)] = i
    scopes = [*(sc for f in site.findings for sc in f.scopes), *known]
    total = len({(s.span.path, s.span.line) for s in site.steps})

    note = f"{len(shown)} steps from source to sink"
    if len(shown) < total:
        note += f" (thinned from {total}; sources, sinks, calls and entries are all kept)"
    if site.stitched:
        note += ". STITCHED: the path crosses files and was assembled from two separately analysed halves"
    sections = [
        f"## Path\n{note}.\n{_steps_text(shown, reader, opts)}",
        "## Code around every step\nLine numbers are real. Each marked line is labelled with the "
        "number of the step it belongs to.\n\n" + _code_around_steps(shown, scopes, edge_of, reader, opts),
    ]
    if site.stitched:
        sections.append(_edges_text(site, index_to_n, reader, opts))
    return sections


def build_prompt(
    site: Site, reader: SourceReader, opts: ContextOptions = ContextOptions(), known_scopes: Sequence[Scope] = ()
) -> str:
    """The user message for one site.

    It opens with a title and the rules that fired, adds the guidance for the site's CWE if there
    is any, then the path sections (a path site) or one flagged excerpt (a pattern site), and ends
    with the instruction. `known_scopes` are function and class ranges from every finding in the
    run, not only this site's: they let excerpts use signatures and stop at the edge of a
    neighbouring function.
    """
    if site.kind == "path":
        title = "Stitched taint path" if site.stitched else "Taint path"
        parts = [f"# {title} to triage: sink at {site.path}:{site.line}"]
    else:
        parts = [f"# Finding at {site.path}:{site.line}"]
    parts.append(_rules_section(site, opts))
    hint = cwe_hint(site.cwe)
    if hint:
        parts.append(f"Guidance for {site.cwe}: {hint}")

    if site.kind == "path":
        parts.extend(_path_sections(site, reader, opts, known_scopes))
    else:
        parts.append(_flagged_section(site, reader, opts, known_scopes))

    parts.append("Assess whether this is a real vulnerability.")
    # Collapse the runs of blank lines that an empty section would leave behind.
    return re.sub(r"\n{3,}", "\n\n", "\n\n".join(parts)).strip() + "\n"
