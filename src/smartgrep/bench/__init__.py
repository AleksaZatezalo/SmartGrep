"""Evaluation harness: score the analyzer and the LLM triage against known ground truth (IRIS metrics)."""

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
