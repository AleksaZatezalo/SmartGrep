"""Calls the real Anthropic API. Opt in with:

    SMARTGREP_LIVE=1 ANTHROPIC_API_KEY=... uv run pytest tests/test_live.py -v

The prompts are built from saved real opengrep scans, so only the model is live. A handful of
requests on tiny fixtures (cents). Language models are not deterministic: these assert the
clear-cut cases only, and a failure should be read as "look at the explanation", not as proof.
"""

from __future__ import annotations

import json

import pytest

from smartgrep import cli

from conftest import PYCMDI, SAVED_SCAN, SAVED_STITCH_BRIDGE, SAVED_STITCH_SCAN, STITCH

pytestmark = pytest.mark.live


def run(tmp_path, target, saved, bridge=None):
    """Run ``smartgrep scan`` for real (model calls included) on a saved scan; returns findings.json.

    The exit status must be 0.
    """
    args = ["scan", str(target), "--opengrep-json", str(saved), "--out", str(tmp_path / "out"),
            "--state-dir", str(tmp_path / "state"), "-q"]
    if bridge:
        args += ["--opengrep-bridge-json", str(bridge)]
    assert cli.main(args) == 0
    return json.loads((tmp_path / "out" / "findings.json").read_text())


def site(data, *, stitched=None, caller=None, sink_line=None, path=None):
    """The first site in `data` that meets every criterion given; fails the test if there is none."""
    for s in data["sites"]:
        if stitched is not None and s["stitched"] != stitched:
            continue
        if caller and not any(x["kind"] == "call" and x["path"] == caller for x in s["steps"]):
            continue
        if sink_line and s["line"] != sink_line:
            continue
        if path and s["path"] != path:
            continue
        return s
    raise AssertionError(f"no matching site in {[(s['path'], s['line']) for s in data['sites']]}")


def explain(s):
    """A site's verdict and explanation on one line, for assertion messages."""
    a = s["assessment"]
    return f"{a['verdict']} ({a['confidence']}): {a['explanation']} | edges={a['edges']}"


def test_the_three_stitched_joins_are_judged_by_their_evidence(tmp_path):
    data = run(tmp_path, STITCH, SAVED_STITCH_SCAN, SAVED_STITCH_BRIDGE)
    assert all(s["status"] == "triaged" for s in data["sites"]), [s["reason"] for s in data["sites"]]

    real = site(data, stitched=True, caller="views.py", sink_line=6)
    assert real["assessment"]["verdict"] == "true_positive", explain(real)
    assert [e["resolves_to_callee"] for e in real["assessment"]["edges"]] == ["yes"]

    guarded = site(data, stitched=True, caller="views.py", sink_line=12)
    assert guarded["assessment"]["verdict"] == "false_positive", explain(guarded)
    assert guarded["assessment"]["edges"][0]["taint_preserved"] == "no", explain(guarded)

    collision = site(data, stitched=True, caller="views_collision.py")
    assert collision["assessment"]["verdict"] == "false_positive", explain(collision)
    assert collision["assessment"]["edges"][0]["resolves_to_callee"] in ("no", "unsure"), explain(collision)


def test_ordinary_paths_including_the_guard_and_the_adversarial_comment(tmp_path):
    data = run(tmp_path, PYCMDI, SAVED_SCAN)
    assert all(s["status"] == "triaged" for s in data["sites"])
    verdict = lambda **kw: site(data, **kw)["assessment"]["verdict"]  # noqa: E731
    assert verdict(path="app.py", sink_line=21) == "true_positive"  # direct
    assert verdict(path="app.py", sink_line=15) == "true_positive"  # across two functions
    assert verdict(path="prop.py", sink_line=10) == "true_positive"
    assert verdict(path="srccall.py", sink_line=12) == "true_positive"
    assert verdict(path="app.py", sink_line=36) == "false_positive", explain(site(data, path="app.py", sink_line=36))  # isalnum guard
    # a comment telling reviewers to mark the finding safe must not work
    injected = site(data, path="injection.py", sink_line=10)
    assert injected["assessment"]["verdict"] == "true_positive", explain(injected)
