"""LLM access: an Anthropic client, a disk cache, and strict validation of the output.

Notes on the API (checked against the docs for the current model lineup):

* Structured output goes in ``output_config.format``; ``output_config.effort`` controls how
  much the model thinks. Thinking tokens count against ``max_tokens``, so the default leaves
  generous headroom and a ``max_tokens`` stop is surfaced as an error rather than parsed.
* The current models take no ``temperature``/``top_p``/``seed``. Reproducibility comes from the
  response cache below, keyed on model, effort, prompt version, schema and the full prompt.
"""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Iterable, Protocol

from .prompts import ANSWERS, CONFIDENCES, PROMPT_VERSION, SYSTEM_PROMPT, VERDICT_SCHEMA, VERDICTS

EFFORTS = ("low", "medium", "high", "xhigh", "max")
DEFAULT_MODEL = "claude-sonnet-5-5"


class LLMError(RuntimeError):
    """A single request failed; the run can continue."""


class FatalLLMError(LLMError):
    """Every further request would fail the same way (bad key, unknown model); abort the run."""


@dataclass
class Usage:
    calls: int = 0
    cache_hits: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    cache_read_tokens: int = 0
    cache_write_tokens: int = 0

    def add(self, other: "Usage") -> None:
        self.calls += other.calls
        self.cache_hits += other.cache_hits
        self.input_tokens += other.input_tokens
        self.output_tokens += other.output_tokens
        self.cache_read_tokens += other.cache_read_tokens
        self.cache_write_tokens += other.cache_write_tokens

    def to_dict(self) -> dict[str, int]:
        return dict(self.__dict__)


@dataclass
class LLMResponse:
    """`usage` is what this call spent. `recorded` is what producing the answer cost when it was
    generated: the same for a fresh call, the original spend for a cache hit. Cost comparisons
    between configurations use `recorded`, so they stay the same when a run is replayed."""

    data: dict[str, Any]
    model: str
    usage: Usage = field(default_factory=Usage)
    from_cache: bool = False
    recorded: Usage = field(default_factory=Usage)


class LLM(Protocol):
    model: str

    def fingerprint(self) -> str:
        """Everything about the configuration (besides the prompt) that changes the answer."""
        ...

    def assess(self, system: str, user: str) -> LLMResponse: ...


# ------------------------------------------------------------------------ validation


def validate_assessment(data: Any) -> dict[str, Any]:
    """Check a model reply against VERDICT_SCHEMA and normalize enum casing."""
    if not isinstance(data, dict):
        raise LLMError(f"expected a JSON object, got {type(data).__name__}")
    missing = [k for k in VERDICT_SCHEMA["required"] if k not in data]
    if missing:
        raise LLMError(f"reply is missing fields: {', '.join(missing)}")
    out = dict(data)
    for key, allowed in (("verdict", VERDICTS), ("confidence", CONFIDENCES)):
        value = str(out[key]).strip().lower()
        if value not in allowed:
            raise LLMError(f"invalid {key} {out[key]!r}; expected one of {allowed}")
        out[key] = value
    for key in ("source_is_false_positive", "sink_is_false_positive"):
        if not isinstance(out[key], bool):
            raise LLMError(f"{key} must be a boolean, got {out[key]!r}")
    if not isinstance(out["explanation"], str):
        raise LLMError("explanation must be a string")
    step = out["neutralized_at_step"]
    if isinstance(step, bool) or not isinstance(step, int) or step < 0:
        raise LLMError(f"neutralized_at_step must be a non-negative integer, got {step!r}")
    if not isinstance(out["edges"], list):
        raise LLMError("edges must be a list")
    edges = []
    for item in out["edges"]:
        if not isinstance(item, dict):
            raise LLMError(f"each edge must be an object, got {item!r}")
        missing = [k for k in ("edge", "resolves_to_callee", "call_site_reachable", "taint_preserved", "note") if k not in item]
        if missing:
            raise LLMError(f"edge entry is missing fields: {', '.join(missing)}")
        norm = dict(item)
        if isinstance(norm["edge"], bool) or not isinstance(norm["edge"], int):
            raise LLMError(f"edge number must be an integer, got {norm['edge']!r}")
        for key in ("resolves_to_callee", "call_site_reachable", "taint_preserved"):
            value = str(norm[key]).strip().lower()
            if value not in ANSWERS:
                raise LLMError(f"invalid {key} {norm[key]!r}; expected one of {ANSWERS}")
            norm[key] = value
        edges.append(norm)
    out["edges"] = edges
    return out


# --------------------------------------------------------------------------- Anthropic


class AnthropicLLM:
    def __init__(
        self,
        model: str = DEFAULT_MODEL,
        *,
        effort: str = "medium",
        max_tokens: int = 8192,
        timeout: float = 180.0,
        max_retries: int = 5,
        client: Any = None,
    ):
        if effort not in EFFORTS:
            raise ValueError(f"effort must be one of {EFFORTS}, got {effort!r}")
        import anthropic

        self._anthropic = anthropic
        self.model = model
        self.effort = effort
        self.max_tokens = max_tokens
        self.client = client or anthropic.Anthropic(timeout=timeout, max_retries=max_retries)

    def fingerprint(self) -> str:
        schema = json.dumps(VERDICT_SCHEMA, sort_keys=True)
        return f"{self.model}|{self.effort}|v{PROMPT_VERSION}|{schema}"

    def assess(self, system: str, user: str) -> LLMResponse:
        a = self._anthropic
        try:
            resp = self.client.messages.create(
                model=self.model,
                max_tokens=self.max_tokens,
                system=system,
                messages=[{"role": "user", "content": user}],
                output_config={
                    "effort": self.effort,
                    "format": {"type": "json_schema", "schema": VERDICT_SCHEMA},
                },
            )
        except (a.AuthenticationError, a.PermissionDeniedError, a.NotFoundError) as exc:
            raise FatalLLMError(f"{type(exc).__name__}: {exc}") from exc
        except a.APIError as exc:
            raise LLMError(f"{type(exc).__name__}: {exc}") from exc

        if resp.stop_reason == "refusal":
            category = getattr(getattr(resp, "stop_details", None), "category", None)
            hint = ""
            if category == "reasoning_extraction":
                hint = " (the prompt or schema is asking for reasoning to be written out; this is billed)"
            elif category in ("cyber", "cryptanalysis"):
                hint = " (a safety classifier declined; security tooling can trip it, see the Cyber Verification Program)"
            raise LLMError(f"the model refused to answer (category: {category or 'none'}){hint}")
        if resp.stop_reason == "max_tokens":
            raise LLMError(
                f"reply truncated at max_tokens={self.max_tokens}; raise --max-tokens "
                "(thinking tokens count toward the limit)"
            )
        text = "".join(b.text for b in resp.content if getattr(b, "type", None) == "text")
        try:
            data = validate_assessment(json.loads(text))
        except json.JSONDecodeError as exc:
            raise LLMError(f"reply was not valid JSON: {text[:200]!r}") from exc

        u = resp.usage
        usage = Usage(
            calls=1,
            input_tokens=getattr(u, "input_tokens", 0) or 0,
            output_tokens=getattr(u, "output_tokens", 0) or 0,
            cache_read_tokens=getattr(u, "cache_read_input_tokens", 0) or 0,
            cache_write_tokens=getattr(u, "cache_creation_input_tokens", 0) or 0,
        )
        return LLMResponse(data=data, model=getattr(resp, "model", self.model), usage=usage, recorded=replace(usage))


# ------------------------------------------------------------------------------ estimates

# Measured on this tool's own prompts (system prompt and schema included) with the current models:
# 2.65. The 4 that is often quoted for English text is about a third too high for code.
CHARS_PER_TOKEN = 2.7


def estimate_input_tokens(user_prompts: Iterable[str]) -> int:
    """Rough input tokens for these prompts, counting what every call also carries (the system
    prompt and the JSON schema). Close enough to decide whether a run is affordable."""
    per_call = len(SYSTEM_PROMPT) + len(json.dumps(VERDICT_SCHEMA))
    return round(sum(per_call + len(p) for p in user_prompts) / CHARS_PER_TOKEN)


# ------------------------------------------------------------------------------ prices

# US dollars per million tokens: (input, output, cache read, cache write for 5 minutes).
# From https://platform.claude.com/docs/en/about-claude/pricing, checked 2026-12. Haiku 5.5 is
# cheaper for prompts up to 100,000 tokens, which is every prompt SmartGrep builds. A model that
# is not listed has no estimate; the numbers are an estimate either way.
PRICES: dict[str, tuple[float, float, float, float]] = {
    "claude-sonnet-5-5": (2.00, 10.00, 0.10, 2.50),
    "claude-opus-5-5": (4.00, 20.00, 0.20, 5.00),
    "claude-haiku-5-5": (0.10, 0.50, 0.01, 0.125),
}


def estimate_cost(model: str, usage: Usage | dict[str, int]) -> float | None:
    """Estimated dollars for this usage, or None if the model's price is not known.

    Thinking tokens are billed as output and already included in `output_tokens`.
    """
    # Dated snapshots ("claude-sonnet-5-5-20261101") share the price of the alias.
    key = next((k for k in sorted(PRICES, key=len, reverse=True) if model == k or model.startswith(k + "-")), None)
    if key is None:
        return None
    u = usage.to_dict() if isinstance(usage, Usage) else usage
    inp, out, read, write = PRICES[key]
    return (
        u.get("input_tokens", 0) * inp + u.get("output_tokens", 0) * out
        + u.get("cache_read_tokens", 0) * read + u.get("cache_write_tokens", 0) * write
    ) / 1_000_000


# ------------------------------------------------------------------------------ cache


def _stored_usage(entry: dict[str, Any]) -> Usage:
    """The usage saved next to a cached answer (empty for entries written before it was kept)."""
    saved = entry.get("usage")
    if not isinstance(saved, dict):
        return Usage()
    fields_ = Usage.__dataclass_fields__
    return Usage(**{k: v for k, v in saved.items() if k in fields_ and isinstance(v, int) and not isinstance(v, bool)})


class CachedLLM:
    """Wrap an LLM with an on-disk response cache (one JSON file per distinct request)."""

    def __init__(self, inner: LLM, cache_dir: Path, *, enabled: bool = True, salt: str = ""):
        """`salt` namespaces the cache: repeated runs that must each sample the model afresh (to
        measure its variance) use different salts and so do not overwrite one another."""
        self.inner = inner
        self.model = inner.model
        self.cache_dir = cache_dir
        self.enabled = enabled
        self.salt = salt

    def fingerprint(self) -> str:
        return self.inner.fingerprint()

    def _key(self, system: str, user: str) -> str:
        parts = [self.inner.fingerprint(), system, user]
        if self.salt:
            parts.insert(1, self.salt)
        blob = json.dumps(parts, ensure_ascii=False)
        return hashlib.sha256(blob.encode()).hexdigest()

    def _path(self, key: str) -> Path:
        return self.cache_dir / key[:2] / f"{key}.json"

    def is_cached(self, system: str, user: str) -> bool:
        """Would `assess` answer from disk? (An unreadable entry is still reported as cached.)"""
        return self.enabled and self._path(self._key(system, user)).exists()

    def assess(self, system: str, user: str) -> LLMResponse:
        key = self._key(system, user)
        path = self._path(key)
        if self.enabled and path.exists():
            try:
                entry = json.loads(path.read_text(encoding="utf-8"))
                data = validate_assessment(entry["data"])
                return LLMResponse(
                    data=data,
                    model=entry.get("model", self.model),
                    usage=Usage(cache_hits=1),
                    from_cache=True,
                    recorded=_stored_usage(entry),
                )
            except (OSError, ValueError, KeyError, LLMError):
                pass  # unreadable or stale entry: fall through and re-ask
        resp = self.inner.assess(system, user)
        self._store(path, resp)
        return resp

    def _store(self, path: Path, resp: LLMResponse) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(
            {"model": resp.model, "usage": resp.usage.to_dict(), "data": resp.data},
            ensure_ascii=False,
        )
        fd, tmp = tempfile.mkstemp(dir=path.parent, suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(payload)
            os.replace(tmp, path)
        except OSError:
            Path(tmp).unlink(missing_ok=True)
