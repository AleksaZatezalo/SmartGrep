"""Evaluation harness: score the analyzer and the LLM triage against known ground truth (IRIS metrics).

The modules, in the order data flows through them:

* `case`: the benchmark file format and its loader (code, plus labelled vulnerabilities and decoys).
* `matching`: decides which labels a reported site matches.
* `metrics`: turns labelled site records into IRIS's #Detected, AvgFDR and AvgF1, and into counts of
  what triage did to the real and the false sites.
* `results`: what an evaluation stores (`EvalResults`) and the settings it sweeps (`EvalConfig`).
* `runner`: runs a benchmark, scanning each case once and then judging it under every configuration.
* `report`: renders the results as a console table and a markdown report.

The file format and the authoring loop are described in ``benchmarks/README.md``.
"""

from .case import Benchmark, BenchmarkError, Case, load_benchmark, load_case
from .metrics import POLICIES, Aggregate, SiteRecord
from .report import render_console, render_markdown, spend
from .results import EvalConfig, EvalResults, expand_grid
from .runner import make_scanner, run_benchmark

__all__ = [
    "POLICIES", "Aggregate", "Benchmark", "BenchmarkError", "Case", "EvalConfig", "EvalResults", "SiteRecord",
    "expand_grid", "load_benchmark", "load_case", "make_scanner", "render_console", "render_markdown",
    "run_benchmark", "spend",
]
