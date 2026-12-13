"""Shared test infrastructure: fixture paths, the skip logic for the pytest markers, builders for
findings and sites, and a scripted stand-in for the model.

The markers are declared in pyproject.toml and enforced in `pytest_collection_modifyitems`:
``opengrep`` needs the opengrep binary, ``pack`` needs it and the pinned opengrep-rules checkout
too, and ``live`` needs ``SMARTGREP_LIVE=1`` and an API key. Everything else runs offline, from the
saved opengrep scans in ``fixtures/``.
"""

from __future__ import annotations

import json
import os
import shutil
from dataclasses import replace
from pathlib import Path

import pytest

from smartgrep.llm import LLMResponse, Usage
from smartgrep.models import Edge, Finding, Site, Span, Step
from smartgrep.pipeline import rules_checkout
from smartgrep.rules import RULES_COMMIT, checkout_head

FIXTURES = Path(__file__).parent / "fixtures"
PYCMDI = FIXTURES / "pycmdi"  # deliberately vulnerable code: taint flows inside single files
STITCH = FIXTURES / "stitch"  # deliberately vulnerable code whose flows cross files
# Real opengrep output for those two, recorded by scripts/regenerate_fixtures.py. The offline
# tests parse these instead of running opengrep.
SAVED_SCAN = FIXTURES / "opengrep_pycmdi.json"
SAVED_STITCH_SCAN = FIXTURES / "opengrep_stitch.json"
SAVED_STITCH_BRIDGE = FIXTURES / "opengrep_stitch_bridge.json"  # the bridge scan of STITCH
SARIF_SCHEMA = FIXTURES / "sarif-schema-2.1.0.json"  # the official schema that results.sarif is validated against


def pack_state() -> Path:
    """The state directory whose opengrep-rules checkout the `pack` tests use."""
    return Path(os.environ.get("SMARTGREP_STATE_DIR", ".smartgrep")).resolve()


def pytest_collection_modifyitems(config, items):
    """Skip the tests whose marker needs something this machine lacks (see the module docstring)."""
    has_opengrep = shutil.which("opengrep") is not None
    has_pack = checkout_head(rules_checkout(pack_state())) == RULES_COMMIT
    live = os.environ.get("SMARTGREP_LIVE") == "1" and bool(os.environ.get("ANTHROPIC_API_KEY"))
    for item in items:
        if "opengrep" in item.keywords and not has_opengrep:
            item.add_marker(pytest.mark.skip(reason="opengrep is not installed"))
        if "pack" in item.keywords and not (has_opengrep and has_pack):
            item.add_marker(pytest.mark.skip(reason="needs opengrep and the pinned opengrep-rules checkout (smartgrep rules sync)"))
        if "live" in item.keywords and not live:
            item.add_marker(pytest.mark.skip(reason="set SMARTGREP_LIVE=1 and ANTHROPIC_API_KEY to run"))


@pytest.fixture
def saved_scan() -> dict:
    """The saved opengrep output for the ``pycmdi`` fixture, as raw JSON."""
    return json.loads(SAVED_SCAN.read_text())


@pytest.fixture
def stitch_scan() -> dict:
    """The saved opengrep output for the ``stitch`` fixture, as raw JSON."""
    return json.loads(SAVED_STITCH_SCAN.read_text())


@pytest.fixture
def stitch_bridge() -> dict:
    """The saved bridge scan for the ``stitch`` fixture, as raw JSON."""
    return json.loads(SAVED_STITCH_BRIDGE.read_text())


def step(kind: str, path: str, line: int, text: str = "x") -> Step:
    """A `Step` of the given kind on one line of `path` (columns 1 to 20)."""
    return Step(kind, Span(path, line, 1, line, 20), text)  # type: ignore[arg-type]


def make_trace(src=("a.py", 5), sink=("a.py", 9), middle=()) -> tuple[Step, ...]:
    """source -> middle steps (kind, path, line) -> sink."""
    return (
        step("source", *src, "request.args"),
        *(step(k, p, ln) for k, p, ln in middle),
        step("sink", *sink, "os.system(cmd)"),
    )


def make_finding(
    path: str = "app.py",
    line: int = 10,
    *,
    rule: str = "python.lang.security.rule",
    cwe: tuple[str, ...] = ("CWE-78",),
    severity: str = "ERROR",
    category: str | None = "security",
    end_line: int | None = None,
    trace=(),
    scopes=(),
    uid: str | None = None,
    confidence: str | None = "HIGH",
    message: str = "dangerous call",
    stitched: bool = False,
    edges=(),
) -> Finding:
    """A `Finding` with test-friendly defaults: a CWE-78 ERROR from a security rule at app.py:10.

    `uid` defaults to ``rule:path:line``, so findings that differ in any of those never collide.
    `trace`, `scopes` and `edges` accept any sequence.
    """
    return Finding(
        uid=uid or f"{rule}:{path}:{line}",
        rule_id=rule,
        message=message,
        severity=severity,
        span=Span(path, line, 1, end_line or line, 20),
        category=category,
        cwe=cwe,
        confidence=confidence,
        trace=tuple(trace),
        scopes=tuple(scopes),
        stitched=stitched,
        edges=tuple(edges),
    )


def make_path_finding(
    src=("a.py", 5), sink=("a.py", 9), *, middle=(), rule: str = "r", **kw
) -> Finding:
    """A taint finding whose location is its sink."""
    return make_finding(
        path=sink[0], line=sink[1], rule=rule, trace=make_trace(src, sink, middle),
        uid=kw.pop("uid", f"{rule}:{src[0]}:{src[1]}->{sink[0]}:{sink[1]}"), **kw,
    )


def make_stitched_finding(
    caller="views.py", callee="helpers.py", *, src_line=7, call_line=8, entry_line=5, sink_line=6, name="run_ping", **kw
) -> Finding:
    """A stitched finding: source and call in `caller`, entry and sink in `callee`, joined by one `Edge`.

    `src_line`, `call_line`, `entry_line` and `sink_line` place its four steps.
    """
    trace = (
        step("source", caller, src_line, "request.args.get"),
        step("call", caller, call_line, name),
        step("entry", callee, entry_line, name),
        step("sink", callee, sink_line, "subprocess.run(...)"),
    )
    return make_finding(
        path=callee, line=sink_line, rule=kw.pop("rule", "stitched:r"), trace=trace, stitched=True,
        edges=(Edge(1, 2, name, 1),), confidence="LOW",
        uid=kw.pop("uid", f"stitched:{caller}:{call_line}->{callee}:{sink_line}"), **kw,
    )


def make_site(*findings: Finding, **kw) -> Site:
    """A `Site` over `findings`, placed as `prefilter.group_sites` would: at the first finding's file,
    spanning all of them. Extra keywords (such as ``status``) go to `Site`."""
    first = findings[0]
    sink_path = first.path
    return Site(
        path=sink_path,
        line=min(f.span.line for f in findings),
        end_line=max(f.span.last_line for f in findings),
        cwe=first.cwe[0] if first.cwe else None,
        findings=list(findings),
        **kw,
    )


# A valid model reply: a confident true positive that names no neutralizing step.
DEFAULT_REPLY = {
    "explanation": "looks exploitable (step 1)",
    "neutralized_at_step": 0,
    "edges": [],
    "source_is_false_positive": False,
    "sink_is_false_positive": False,
    "verdict": "true_positive",
    "confidence": "high",
}


def edge_reply(edge=1, resolves="yes", reachable="yes", preserved="yes", note="ok") -> dict:
    """One entry of a reply's ``edges`` list; every answer is "yes" unless overridden."""
    return {"edge": edge, "resolves_to_callee": resolves, "call_site_reachable": reachable,
            "taint_preserved": preserved, "note": note}


class FakeLLM:
    """Deterministic stand-in for the model. `script` maps a substring of the prompt to a reply
    (or an exception to raise); `default` is the reply when no substring matches. Every request is
    recorded in `calls` as ``(system, user)``."""

    model = "fake-model"

    def __init__(self, script=None, default=None):
        self.script = script or {}
        self.default = default or dict(DEFAULT_REPLY)
        self.calls: list[tuple[str, str]] = []

    def fingerprint(self) -> str:
        return "fake|v1"

    def assess(self, system: str, user: str) -> LLMResponse:
        self.calls.append((system, user))
        reply = self.default
        for needle, candidate in self.script.items():
            if needle in user:
                if isinstance(candidate, Exception):
                    raise candidate
                reply = {**self.default, **candidate}
                break
        usage = Usage(calls=1, input_tokens=100, output_tokens=20)
        return LLMResponse(data=json.loads(json.dumps(reply)), model=self.model, usage=usage, recorded=replace(usage))
