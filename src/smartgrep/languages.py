"""Map file names to opengrep-rules directories and markdown fence languages.

This is data, not logic: supporting another language means adding a row.
Rule directories are chosen up front because opengrep pays a fixed per-rule load
cost on every scan (about 20 ms per rule), regardless of target size.
"""

from __future__ import annotations

import os
from pathlib import Path

# Rule directories that apply to files of any language (secrets, CI configs, LLM apps).
ALWAYS_RULESETS = ("generic", "ai")

# extension -> (rule directories, fence language)
_BY_EXT: dict[str, tuple[tuple[str, ...], str]] = {
    ".py": (("python",), "python"),
    ".pyi": (("python",), "python"),
    ".js": (("javascript",), "javascript"),
    ".jsx": (("javascript",), "jsx"),
    ".mjs": (("javascript",), "javascript"),
    ".cjs": (("javascript",), "javascript"),
    ".ts": (("typescript", "javascript"), "typescript"),
    ".tsx": (("typescript", "javascript"), "tsx"),
    ".java": (("java",), "java"),
    ".kt": (("kotlin",), "kotlin"),
    ".kts": (("kotlin",), "kotlin"),
    ".scala": (("scala",), "scala"),
    ".go": (("go",), "go"),
    ".rb": (("ruby",), "ruby"),
    ".php": (("php",), "php"),
    ".cs": (("csharp",), "csharp"),
    ".c": (("c",), "c"),
    ".h": (("c",), "c"),
    ".cc": (("c",), "cpp"),
    ".cpp": (("c",), "cpp"),
    ".cxx": (("c",), "cpp"),
    ".hpp": (("c",), "cpp"),
    ".rs": (("rust",), "rust"),
    ".swift": (("swift",), "swift"),
    ".ex": (("elixir",), "elixir"),
    ".exs": (("elixir",), "elixir"),
    ".ml": (("ocaml",), "ocaml"),
    ".mli": (("ocaml",), "ocaml"),
    ".clj": (("clojure",), "clojure"),
    ".cljs": (("clojure",), "clojure"),
    ".cljc": (("clojure",), "clojure"),
    ".sol": (("solidity",), "solidity"),
    ".tf": (("terraform",), "hcl"),
    ".sh": (("bash",), "bash"),
    ".bash": (("bash",), "bash"),
    ".html": (("html",), "html"),
    ".htm": (("html",), "html"),
    ".json": (("json",), "json"),
    ".yaml": (("yaml",), "yaml"),
    ".yml": (("yaml",), "yaml"),
    ".cls": (("apex",), "apex"),
    ".trigger": (("apex",), "apex"),
}

# Directories never worth walking when sniffing languages.
_SKIP_DIRS = {
    ".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build",
    ".smartgrep", "smartgrep-out", ".tox", ".mypy_cache", ".pytest_cache",
}


def _lookup(name: str) -> tuple[tuple[str, ...], str] | None:
    """The ``(rule directories, fence language)`` row for a file name, or None for an unknown type.

    Dockerfiles are recognized by name (``Dockerfile``, ``Dockerfile.prod``); everything else by
    its lower-cased extension.
    """
    if name == "Dockerfile" or name.startswith("Dockerfile."):
        return (("dockerfile",), "dockerfile")
    return _BY_EXT.get(os.path.splitext(name)[1].lower())


def fence_language(path: str) -> str:
    """Language tag for a markdown code fence; empty string if unknown."""
    hit = _lookup(os.path.basename(path))
    return hit[1] if hit else ""


def inspect_target(target: Path, *, max_files: int = 200_000) -> tuple[set[str], int]:
    """Rule directories relevant to `target`, and how many files of a known language it has.

    The rule set always includes ALWAYS_RULESETS. The count lets the caller notice an opengrep
    run that scanned nothing even though there was code to scan.
    """
    found: set[str] = set(ALWAYS_RULESETS)
    known = 0
    if target.is_file():
        hit = _lookup(target.name)
        if hit:
            found.update(hit[0])
            known = 1
        return found, known
    seen = 0
    for _dirpath, dirnames, filenames in os.walk(target):
        # Assigning to the slice prunes the walk: os.walk will not descend into what is removed.
        dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS]
        for name in filenames:
            seen += 1
            hit = _lookup(name)
            if hit:
                found.update(hit[0])
                known += 1
        # Checked once per directory, so the walk can overshoot `max_files` by that directory's files.
        if seen >= max_files:
            break
    return found, known


def detect_rulesets(target: Path, *, max_files: int = 200_000) -> set[str]:
    """Just the rule directories from `inspect_target`."""
    return inspect_target(target, max_files=max_files)[0]
