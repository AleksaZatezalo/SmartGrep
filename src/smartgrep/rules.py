"""Fetch and select rules from opengrep/opengrep-rules.

The rules are never vendored into this repository. They are fetched on demand into the
state directory at a pinned commit so that results are reproducible. The upstream
LICENSE adds a Commons Clause condition (no selling a product whose value derives from
the rules) on top of LGPL-2.1, and the README says the rules are for "research, testing
& benchmarking". Read it before using this commercially.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
from pathlib import Path
from typing import Callable, Sequence

import yaml

try:  # libyaml: same node offsets, about 10x faster; the self-check in rewrite_ids guards it
    _Loader = yaml.CSafeLoader
except AttributeError:  # pragma: no cover
    _Loader = yaml.SafeLoader

RULES_REPO_URL = "https://github.com/opengrep/opengrep-rules.git"
# Last commit of the (archived) upstream repository, a fork of semgrep-rules from Dec 2024.
RULES_COMMIT = "f1d2b562b414783763fd02a6ed2736eaed622efa"

# Top-level directories of opengrep-rules that contain loadable rules. Everything else
# (scripts, stats, problem-based-packs, ...) is tooling, fixtures or duplicates, and the
# repository root as a whole fails to load because of intentionally invalid fixtures.
KNOWN_RULESETS = (
    "ai", "apex", "bash", "c", "clojure", "csharp", "dockerfile", "elixir", "generic",
    "go", "html", "java", "javascript", "json", "kotlin", "ocaml", "php", "python",
    "ruby", "rust", "scala", "solidity", "swift", "terraform", "typescript", "yaml",
)

LICENSE_NOTICE = (
    "opengrep-rules is LGPL-2.1 with a Commons Clause condition and is intended for "
    "research, testing and benchmarking; see LICENSE in the checkout before commercial use."
)


class RulesError(RuntimeError):
    """The rule pack could not be fetched, checked out or staged. Reported without a traceback."""


def _git(args: list[str], *, cwd: Path | None = None) -> str:
    """Run git and return its stripped stdout. A missing git or a non-zero exit raises `RulesError`."""
    try:
        proc = subprocess.run(
            ["git", *args], cwd=cwd, capture_output=True, text=True, check=False
        )
    except FileNotFoundError as exc:
        raise RulesError("git is required to fetch the rules but was not found on PATH") from exc
    if proc.returncode != 0:
        raise RulesError(f"git {' '.join(args)} failed: {proc.stderr.strip() or proc.stdout.strip()}")
    return proc.stdout.strip()


def checkout_head(dest: Path) -> str | None:
    """Commit currently checked out in `dest`, or None if it is not a git checkout."""
    if not (dest / ".git").exists():
        return None
    try:
        return _git(["rev-parse", "HEAD"], cwd=dest)
    except RulesError:
        return None


def sync_rules(
    dest: Path,
    *,
    url: str = RULES_REPO_URL,
    commit: str = RULES_COMMIT,
    log: Callable[[str], None] = lambda _m: None,
) -> Path:
    """Ensure `dest` holds opengrep-rules at `commit`. Idempotent.

    Only that one commit is fetched (depth 1), so the download is a single snapshot of the rules.
    An existing non-empty directory that is not a git checkout is never overwritten. `log`
    receives progress messages and, after a fetch, the license notice.
    """
    if checkout_head(dest) == commit:
        return dest
    if dest.exists() and any(dest.iterdir()) and not (dest / ".git").exists():
        raise RulesError(f"{dest} exists and is not a git checkout; refusing to overwrite it")
    log(f"fetching {url} @ {commit[:8]} into {dest}")
    dest.mkdir(parents=True, exist_ok=True)
    if not (dest / ".git").exists():
        _git(["init", "-q", str(dest)])
        _git(["remote", "add", "origin", url], cwd=dest)
    _git(["fetch", "-q", "--depth", "1", "origin", commit], cwd=dest)
    _git(["checkout", "-q", "--detach", "FETCH_HEAD"], cwd=dest)
    head = checkout_head(dest)
    if head != commit:
        raise RulesError(f"expected {commit} after checkout but found {head}")
    log(LICENSE_NOTICE)
    return dest


def select_rule_dirs(root: Path, rulesets: set[str]) -> list[Path]:
    """Existing rule directories under `root` for the requested rule sets, in stable order."""
    return [root / name for name in KNOWN_RULESETS if name in rulesets and (root / name).is_dir()]


# ------------------------------------------------------------------ unique rule ids
#
# Opengrep's --experimental engine (needed for --output-enclosing-context) does not rewrite
# rule ids the way the default engine does, so two rules that share an id silently overwrite
# each other: in opengrep-rules the Kubernetes and docker-compose `seccomp-confinement-disabled`
# rules collide and only one of them fires. Staging gives every rule the registry-style id
# (`python.lang.security.audit.foo`) before the scan, which also makes ids stable across
# machines and engine modes.

# Part of the marker that says a staged tree is current: bump it when the staging itself changes.
STAGE_VERSION = "1"


def unique_id(src_root: Path, file: Path, rule_id: str) -> str:
    """Registry-style id: the file's directory below the rule set's parent, dotted, plus the id.

    A rule file directly inside `src_root` keeps its plain id, as opengrep's own rewriting does.
    """
    if file.parent == src_root:
        return rule_id
    return ".".join(file.relative_to(src_root.parent).parent.parts) + "." + rule_id


def _plain_or_quoted(value: str) -> str:
    """`value` as a YAML scalar: bare if it reads back unchanged, else JSON-quoted (valid YAML)."""
    return value if yaml.safe_load(value) == value else json.dumps(value)


def rewrite_ids(text: str, new_id: Callable[[str], str]) -> tuple[str, int, bool]:
    """Replace each rule-level ``id`` scalar of a rules file, touching nothing else.

    Returns ``(new text, rules changed, ok)``. The edit is made at the exact position of the YAML
    node, so rules whose *patterns* contain ``- id: ...`` (rules that match other rule files)
    are not affected. If the node offsets do not line up with the text, the file is returned
    unchanged with ``ok=False`` rather than risk corrupting it.
    """
    try:
        root = yaml.compose(text, Loader=_Loader)
    except yaml.YAMLError:
        return text, 0, False
    if not isinstance(root, yaml.MappingNode):
        return text, 0, True
    rules = next((v for k, v in root.value if getattr(k, "value", None) == "rules"), None)
    if not isinstance(rules, yaml.SequenceNode):
        return text, 0, True
    edits: list[tuple[int, int, str, str]] = []
    for rule in rules.value:
        if not isinstance(rule, yaml.MappingNode):
            continue
        for k, v in rule.value:
            if getattr(k, "value", None) == "id" and isinstance(v, yaml.ScalarNode):
                new = new_id(v.value)
                if new != v.value:
                    edits.append((v.start_mark.index, v.end_mark.index, new, v.value))
    # Apply from the end of the file backwards so the offsets of the remaining edits stay valid.
    for start, end, new, old in sorted(edits, reverse=True):
        try:
            # The offsets must delimit exactly the scalar being replaced; if not, leave the file alone.
            if yaml.safe_load(text[start:end]) != old:
                return text, 0, False
        except yaml.YAMLError:
            return text, 0, False
        text = text[:start] + _plain_or_quoted(new) + text[end:]
    return text, len(edits), True


def _slug(path: Path) -> str:
    """A directory name for a staged source: its own name plus a hash of its full path, so two
    sources with the same name (``rules/``, ``rules/``) never share a staging directory."""
    digest = hashlib.sha1(str(path).encode()).hexdigest()[:8]
    return f"{path.name}-{digest}"


def stage_rules(
    sources: Sequence[Path], dest_root: Path, *, key: str, log: Callable[[str], None] = lambda _m: None
) -> list[Path]:
    """Copy rule files into `dest_root/<key>/` with unique ids; returns one directory per source.

    `key` identifies the content (the pack commit, or a hash for custom rules), so a staged tree
    is built once and reused. Test fixtures (``*.test.yaml``) are not rules and are skipped.

    A source is a directory (its layout is kept) or a single rule file. A marker file is written
    last, so a copy that was interrupted is redone instead of being trusted.
    """
    staged: list[Path] = []
    for src in sources:
        src = src.resolve()
        if src.is_file():
            files, base = [src], src.parent
        else:
            files, base = sorted(p for p in src.rglob("*") if p.suffix in (".yaml", ".yml") and ".test." not in p.name), src
        target = dest_root / key / _slug(src)
        marker = target / ".staged"
        stamp = f"{STAGE_VERSION}|{key}|{src}"
        # Already staged for this version, content key and source: reuse it.
        if marker.exists() and marker.read_text() == stamp:
            staged.append(target if src.is_dir() else target)
            continue
        shutil.rmtree(target, ignore_errors=True)
        target.mkdir(parents=True)
        untouched = 0
        seen: set[str] = set()  # per source, so the result does not depend on the other sources

        def unique(rid: str, f: Path) -> str:
            """The final id for rule `rid` of file `f`: registry-style, and suffixed ``-2``, ``-3``, ...
            if that id was already used in this source."""
            new = unique_id(base, f, rid) if src.is_dir() else rid
            candidate, n = new, 1
            while candidate in seen:  # a few upstream files repeat an id inside one file
                n += 1
                candidate = f"{new}-{n}"
            seen.add(candidate)
            return candidate

        for f in files:
            new_text, _, ok = rewrite_ids(f.read_text(encoding="utf-8"), lambda rid, f=f: unique(rid, f))
            if not ok:
                untouched += 1
            dst = target / (f.relative_to(base) if src.is_dir() else Path(f.name))
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_text(new_text, encoding="utf-8")
        if untouched:
            log(f"staging {src.name}: {untouched} rule file(s) could not be rewritten and were copied as is")
        marker.write_text(stamp)
        staged.append(target)
    return staged
