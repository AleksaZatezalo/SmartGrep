"""What an evaluation produces, and how it is stored.

Results hold raw labelled site records, not metrics. Metrics are recomputed from the records
whenever they are needed, so a report can be re-rendered, and a metric definition corrected,
without rerunning (or paying for) any LLM calls.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Mapping, Sequence

from ..context import ContextOptions
from ..llm import DEFAULT_MODEL, estimate_cost
from .metrics import (
    Aggregate, Confusion, SiteRecord, add_confusions, aggregate, case_metrics, confusion,
)

SCHEMA_VERSION = 1  # of results.json: `EvalResults.from_dict` refuses any other


@dataclass(frozen=True)
class EvalConfig:
    """One point of the sweep: the settings that change what the model sees or how it is asked."""

    model: str = DEFAULT_MODEL
    effort: str = "medium"
    context_lines: int = ContextOptions.context_lines
    whole_function_lines: int = ContextOptions.whole_function_lines
    stitch: bool = True
    max_tokens: int = 8192

    @property
    def name(self) -> str:
        """A compact label that tells configurations apart in tables, e.g. ``sonnet-5-5/medium/ctx5/fn40/stitch``."""
        model = self.model.removeprefix("claude-")
        return f"{model}/{self.effort}/ctx{self.context_lines}/fn{self.whole_function_lines}/{'stitch' if self.stitch else 'nostitch'}"

    def context(self) -> ContextOptions:
        """The `ContextOptions` this configuration asks for."""
        return ContextOptions(context_lines=self.context_lines, whole_function_lines=self.whole_function_lines)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "EvalConfig":
        """A configuration from stored data; keys that are missing take their defaults."""
        return cls(**{k: data[k] for k in cls.__dataclass_fields__ if k in data})


def expand_grid(
    *,
    models: Sequence[str] = (DEFAULT_MODEL,),
    efforts: Sequence[str] = ("medium",),
    context_lines: Sequence[int] = (ContextOptions.context_lines,),
    whole_function_lines: Sequence[int] = (ContextOptions.whole_function_lines,),
    stitch: Sequence[bool] = (True,),
    max_tokens: int = 8192,
) -> list[EvalConfig]:
    """Every combination of the given values, in a stable order (first option varies slowest)."""
    out: list[EvalConfig] = []
    for model in models:
        for effort in efforts:
            for ctx in context_lines:
                for whole in whole_function_lines:
                    for st in stitch:
                        out.append(EvalConfig(model, effort, ctx, whole, st, max_tokens))
    return out


@dataclass
class CaseRun:
    """One case under one configuration: its labelled site records, what the run cost, and how long it took."""

    case_id: str
    vulnerabilities: list[str]  # ids of the vulnerabilities the case labels
    records: list[SiteRecord]
    usage: dict[str, int] = field(default_factory=dict)  # spent by this run (cache hits are free)
    recorded: dict[str, int] = field(default_factory=dict)  # what the answers cost when generated
    seconds: float = 0.0
    planned_calls: int = 0  # sites that were (or would be) sent to the model
    prompt_chars: int = 0  # total length of those prompts
    stitch: dict[str, Any] = field(default_factory=dict)  # counters from stitching
    dropped: dict[str, int] = field(default_factory=dict)  # findings removed by the scope filters, by reason

    @property
    def errors(self) -> int:
        """Sites whose request failed."""
        return sum(r.status == "error" for r in self.records)


def _sum_usage(parts) -> dict[str, int]:
    """Add up usage dicts key by key."""
    total: dict[str, int] = {}
    for part in parts:
        for k, v in part.items():
            total[k] = total.get(k, 0) + v
    return total


@dataclass
class Run:
    """One configuration run once over all cases (`repeat` counts from 0 when a sweep repeats runs)."""

    config: EvalConfig
    repeat: int
    cases: list[CaseRun]

    def records(self) -> list[SiteRecord]:
        """Every site record of the run, over all cases."""
        return [r for c in self.cases for r in c.records]

    def aggregate(self, policy: str) -> Aggregate:
        """IRIS's metrics for the run under `policy`."""
        return aggregate([case_metrics(c.vulnerabilities, c.records, policy) for c in self.cases])

    def confusion(self, policy: str) -> Confusion:
        """What `policy` did to the analyzer's sites, summed over the cases."""
        return add_confusions([confusion(c.records, policy) for c in self.cases])

    def usage(self) -> dict[str, int]:
        """Tokens this run spent; answers replayed from the cache cost nothing."""
        return _sum_usage(c.usage for c in self.cases)

    def recorded(self) -> dict[str, int]:
        """Tokens the answers cost to produce. Unlike `usage` this does not drop to zero when a run
        is replayed from the cache, so it is what to compare configurations on."""
        return _sum_usage(c.recorded for c in self.cases)

    def cost(self) -> float | None:
        """Estimated dollars the answers cost to produce, or None if the model's price is unknown."""
        return estimate_cost(self.config.model, self.recorded())

    def seconds(self) -> float:
        """Time spent judging the cases."""
        return sum(c.seconds for c in self.cases)

    def errors(self) -> int:
        """Sites whose request failed, over all cases."""
        return sum(c.errors for c in self.cases)


@dataclass
class EvalResults:
    """Everything an evaluation produced: what was run, and every run. ``to_dict`` is the content of results.json."""

    benchmark: str
    description: str
    cases: list[dict[str, Any]]  # per case: id, description, and the numbers of labelled vulnerabilities and decoys
    runs: list[Run]
    dry_run: bool = False
    repeats: int = 1
    meta: dict[str, Any] = field(default_factory=dict)  # opengrep version, rules, duration, planned calls

    def configs(self) -> list[EvalConfig]:
        """The distinct configurations, in the order they first ran."""
        seen: dict[str, EvalConfig] = {}
        for run in self.runs:
            seen.setdefault(run.config.name, run.config)
        return list(seen.values())

    def runs_for(self, config: EvalConfig) -> list[Run]:
        """The runs (one per repeat) of a configuration."""
        return [r for r in self.runs if r.config == config]

    # -- storage ---------------------------------------------------------------------

    def to_dict(self) -> dict[str, Any]:
        """The results as JSON-ready data. Site records are stored; metrics are not (see the module docstring)."""
        return {
            "schema_version": SCHEMA_VERSION,
            "benchmark": self.benchmark,
            "description": self.description,
            "dry_run": self.dry_run,
            "repeats": self.repeats,
            "meta": self.meta,
            "cases": self.cases,
            "runs": [
                {
                    "config": asdict(run.config),
                    "repeat": run.repeat,
                    "cases": [
                        {**{k: v for k, v in asdict(c).items() if k != "records"}, "records": [r.to_dict() for r in c.records]}
                        for c in run.cases
                    ],
                }
                for run in self.runs
            ],
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "EvalResults":
        """Read results back from `to_dict` output. Raises `ValueError` for another schema version."""
        if data.get("schema_version") != SCHEMA_VERSION:
            raise ValueError(f"unsupported results schema {data.get('schema_version')!r} (expected {SCHEMA_VERSION})")
        runs = [
            Run(
                config=EvalConfig.from_dict(r["config"]),
                repeat=r["repeat"],
                cases=[
                    CaseRun(
                        case_id=c["case_id"], vulnerabilities=c["vulnerabilities"],
                        records=[SiteRecord.from_dict(x) for x in c["records"]], usage=c.get("usage", {}),
                        recorded=c.get("recorded", {}), seconds=c.get("seconds", 0.0), planned_calls=c.get("planned_calls", 0),
                        prompt_chars=c.get("prompt_chars", 0), stitch=c.get("stitch", {}), dropped=c.get("dropped", {}),
                    )
                    for c in r["cases"]
                ],
            )
            for r in data["runs"]
        ]
        return cls(
            benchmark=data["benchmark"], description=data.get("description", ""), cases=data["cases"], runs=runs,
            dry_run=data.get("dry_run", False), repeats=data.get("repeats", 1), meta=data.get("meta", {}),
        )
