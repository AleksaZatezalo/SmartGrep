"""Tests for `smartgrep.llm`: the output schema, validation of replies, the Anthropic client (against
a stub, never the network), the on-disk response cache, and the cost and token estimates.
"""

from __future__ import annotations

import hashlib
import json
import types

import anthropic
import pytest

try:  # anthropic 2.x ships its own fork of httpx
    import httpx2 as httpx
except ImportError:  # pragma: no cover
    import httpx  # type: ignore[no-redef]

from smartgrep.llm import (
    CHARS_PER_TOKEN, EFFORTS, AnthropicLLM, CachedLLM, FatalLLMError, LLMError, LLMResponse, Usage, estimate_input_tokens,
    validate_assessment,
)
from smartgrep.prompts import PROMPT_VERSION, SYSTEM_PROMPT, VERDICT_SCHEMA

from conftest import DEFAULT_REPLY, FakeLLM, edge_reply

# ------------------------------------------------------------------ the schema

# Keywords the structured-output API rejects (docs: "JSON Schema limitations").
UNSUPPORTED = {"minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum", "multipleOf", "minLength", "maxLength", "oneOf", "not", "maxItems", "uniqueItems"}


def _walk(node):
    """Every dict inside a nested JSON structure, the structure's own root first."""
    if isinstance(node, dict):
        yield node
        for v in node.values():
            yield from _walk(v)
    elif isinstance(node, list):
        for v in node:
            yield from _walk(v)


def test_schema_only_uses_what_structured_outputs_supports():
    for sub in _walk(VERDICT_SCHEMA):
        assert not UNSUPPORTED & set(sub), f"unsupported keyword in {sub}"
        if sub.get("type") == "object":
            assert sub["additionalProperties"] is False
            assert set(sub["required"]) == set(sub["properties"])  # all required: keeps property order
        if sub.get("type") == "array":
            assert "minItems" not in sub or sub["minItems"] in (0, 1)


def test_the_explanation_comes_before_the_verdict():
    # Required properties are emitted in schema order: reasoning before judgment (IRIS).
    order = list(VERDICT_SCHEMA["required"])
    assert order.index("explanation") < order.index("verdict")
    assert order.index("edges") < order.index("verdict")


def test_the_schema_does_not_ask_for_reasoning_in_the_forbidden_shapes():
    # The API documents a reasoning/thinking/trace field (or a request for reasoning in full)
    # as a trigger for billed `reasoning_extraction` refusals.
    names = {k.lower() for sub in _walk(VERDICT_SCHEMA) for k in sub.get("properties", {})}
    assert not {"reasoning", "thinking", "trace", "scratchpad", "chain_of_thought"} & names
    assert "step-by-step" not in SYSTEM_PROMPT.lower() and "chain of thought" not in SYSTEM_PROMPT.lower()


# ------------------------------------------------------------------ validation


def test_a_good_reply_is_normalized():
    reply = {**DEFAULT_REPLY, "verdict": " True_Positive ", "confidence": "HIGH", "edges": [edge_reply(1, "Yes", "NO", "Unsure")]}
    out = validate_assessment(reply)
    assert out["verdict"] == "true_positive" and out["confidence"] == "high"
    assert [(e["resolves_to_callee"], e["call_site_reachable"], e["taint_preserved"]) for e in out["edges"]] == [("yes", "no", "unsure")]


@pytest.mark.parametrize(
    "patch, message",
    [
        ({"verdict": "maybe"}, "invalid verdict"),
        ({"confidence": "certain"}, "invalid confidence"),
        ({"source_is_false_positive": "no"}, "must be a boolean"),
        ({"explanation": 5}, "explanation must be a string"),
        ({"neutralized_at_step": -1}, "non-negative integer"),
        ({"neutralized_at_step": True}, "non-negative integer"),
        ({"neutralized_at_step": "2"}, "non-negative integer"),
        ({"edges": "none"}, "edges must be a list"),
        ({"edges": ["x"]}, "each edge must be an object"),
        ({"edges": [{"edge": 1}]}, "edge entry is missing fields"),
        ({"edges": [{**edge_reply(), "taint_preserved": "maybe"}]}, "invalid taint_preserved"),
        ({"edges": [{**edge_reply(), "edge": "1"}]}, "edge number must be an integer"),
    ],
)
def test_invalid_replies_are_rejected(patch, message):
    with pytest.raises(LLMError, match=message):
        validate_assessment({**DEFAULT_REPLY, **patch})


def test_missing_and_non_object_replies_are_rejected():
    with pytest.raises(LLMError, match="missing fields"):
        validate_assessment({"verdict": "true_positive"})
    with pytest.raises(LLMError, match="JSON object"):
        validate_assessment([])


# --------------------------------------------------------------------- Anthropic


class StubMessages:
    """Stands in for ``client.messages``: returns (or raises) the scripted responses in order and
    records the keyword arguments of every request."""

    def __init__(self, *responses):
        self.responses, self.calls = list(responses), []

    def create(self, **kw):
        self.calls.append(kw)
        r = self.responses.pop(0)
        if isinstance(r, Exception):
            raise r
        return r


def stub(*responses) -> types.SimpleNamespace:
    """A client whose ``messages`` is a `StubMessages` with these responses."""
    return types.SimpleNamespace(messages=StubMessages(*responses))


def reply(data=None, *, stop="end_turn", text=None, tokens=(10, 5), category=None):
    """A response shaped like the SDK's: a thinking block, then a text block holding `data` as JSON
    (`DEFAULT_REPLY` if None, or `text` verbatim). `category` fills ``stop_details`` for a refusal."""
    block = types.SimpleNamespace(type="text", text=text if text is not None else json.dumps(DEFAULT_REPLY if data is None else data))
    thinking = types.SimpleNamespace(type="thinking", text="ignored")
    return types.SimpleNamespace(
        stop_reason=stop, content=[thinking, block], model="claude-test",
        usage=types.SimpleNamespace(input_tokens=tokens[0], output_tokens=tokens[1], cache_read_input_tokens=3, cache_creation_input_tokens=1),
        stop_details=types.SimpleNamespace(category=category) if category else None,
    )


def http_error(cls, status):
    """An SDK API error of class `cls` for an HTTP response with this status."""
    request = httpx.Request("POST", "https://api.anthropic.com/v1/messages")
    return cls("boom", response=httpx.Response(status, request=request), body=None)


def test_request_shape_matches_the_documented_api():
    client = stub(reply())
    llm = AnthropicLLM("claude-sonnet-5-5", effort="medium", max_tokens=1234, client=client)
    resp = llm.assess("SYSTEM", "USER")
    [kw] = client.messages.calls
    assert kw["model"] == "claude-sonnet-5-5" and kw["max_tokens"] == 1234
    assert kw["system"] == "SYSTEM" and kw["messages"] == [{"role": "user", "content": "USER"}]
    assert kw["output_config"] == {"effort": "medium", "format": {"type": "json_schema", "schema": VERDICT_SCHEMA}}
    # the current models take no sampling parameters; sending any would be rejected
    assert set(kw) == {"model", "max_tokens", "system", "messages", "output_config"}
    assert resp.data["verdict"] == "true_positive" and resp.model == "claude-test" and not resp.from_cache


def test_usage_comes_from_the_response_and_thinking_blocks_are_ignored():
    resp = AnthropicLLM(client=stub(reply(tokens=(100, 40)))).assess("s", "u")
    assert resp.usage == Usage(calls=1, input_tokens=100, output_tokens=40, cache_read_tokens=3, cache_write_tokens=1)


def test_effort_is_validated():
    with pytest.raises(ValueError, match="effort"):
        AnthropicLLM(effort="extreme", client=stub())
    assert set(EFFORTS) == {"low", "medium", "high", "xhigh", "max"}


@pytest.mark.parametrize(
    "response, message",
    [
        (reply(stop="refusal", category="reasoning_extraction", text=""), r"category: reasoning_extraction.*billed"),
        (reply(stop="refusal", category="cyber", text=""), r"category: cyber.*Cyber Verification Program"),
        (reply(stop="refusal", text=""), r"category: none"),
        (reply(stop="max_tokens", text="{"), r"--max-tokens.*thinking"),
        (reply(text="not json"), r"not valid JSON"),
        (reply(data={**DEFAULT_REPLY, "verdict": "maybe"}), r"invalid verdict"),
    ],
)
def test_bad_replies_are_per_request_errors(response, message):
    with pytest.raises(LLMError, match=message) as err:
        AnthropicLLM(client=stub(response)).assess("s", "u")
    assert not isinstance(err.value, FatalLLMError)


@pytest.mark.parametrize("cls, status", [(anthropic.AuthenticationError, 401), (anthropic.PermissionDeniedError, 403), (anthropic.NotFoundError, 404)])
def test_errors_that_would_repeat_for_every_request_are_fatal(cls, status):
    with pytest.raises(FatalLLMError):
        AnthropicLLM(client=stub(http_error(cls, status))).assess("s", "u")


@pytest.mark.parametrize("cls, status", [(anthropic.RateLimitError, 429), (anthropic.InternalServerError, 500), (anthropic.BadRequestError, 400)])
def test_other_api_errors_fail_only_that_request(cls, status):
    with pytest.raises(LLMError) as err:
        AnthropicLLM(client=stub(http_error(cls, status))).assess("s", "u")
    assert not isinstance(err.value, FatalLLMError)


def test_the_fingerprint_covers_model_effort_prompt_version_and_schema():
    base = AnthropicLLM("m1", effort="medium", client=stub()).fingerprint()
    assert base != AnthropicLLM("m2", effort="medium", client=stub()).fingerprint()
    assert base != AnthropicLLM("m1", effort="high", client=stub()).fingerprint()
    assert f"v{PROMPT_VERSION}" in base and '"edges"' in base


# ------------------------------------------------------------------------ cache


def test_second_identical_request_is_served_from_disk(tmp_path):
    inner = FakeLLM()
    llm = CachedLLM(inner, tmp_path)
    first = llm.assess("sys", "user")
    second = llm.assess("sys", "user")
    assert len(inner.calls) == 1
    assert not first.from_cache and second.from_cache
    assert second.data == first.data and second.usage == Usage(cache_hits=1)


def test_anything_that_changes_the_request_changes_the_cache_key(tmp_path):
    inner = FakeLLM()
    llm = CachedLLM(inner, tmp_path)
    llm.assess("sys", "user")
    llm.assess("sys", "user 2")
    llm.assess("sys 2", "user")
    assert len(inner.calls) == 3

    class Other(FakeLLM):
        def fingerprint(self):
            return "other-config"

    other = Other()
    CachedLLM(other, tmp_path).assess("sys", "user")  # same prompt, different model/effort
    assert len(other.calls) == 1


def test_refresh_ignores_the_cache_but_still_writes_to_it(tmp_path):
    inner = FakeLLM()
    CachedLLM(inner, tmp_path).assess("s", "u")
    refreshing = CachedLLM(inner, tmp_path, enabled=False)
    assert not refreshing.assess("s", "u").from_cache
    assert len(inner.calls) == 2
    assert CachedLLM(inner, tmp_path).assess("s", "u").from_cache


def test_a_corrupt_or_outdated_cache_entry_is_asked_again(tmp_path):
    inner = FakeLLM()
    llm = CachedLLM(inner, tmp_path)
    llm.assess("s", "u")
    [entry] = list(tmp_path.rglob("*.json"))
    entry.write_text("{ not json")
    assert not llm.assess("s", "u").from_cache
    entry.write_text(json.dumps({"model": "x", "data": {"verdict": "true_positive"}}))  # missing fields
    assert not llm.assess("s", "u").from_cache
    assert len(inner.calls) == 3


def test_failures_are_not_cached(tmp_path):
    class Flaky(FakeLLM):
        def assess(self, system, user):
            self.calls.append((system, user))
            if len(self.calls) == 1:
                raise LLMError("boom")
            return LLMResponse(data=dict(DEFAULT_REPLY), model="m", usage=Usage(calls=1))

    inner = Flaky()
    llm = CachedLLM(inner, tmp_path)
    with pytest.raises(LLMError):
        llm.assess("s", "u")
    assert llm.assess("s", "u").data["verdict"] == "true_positive"
    assert len(inner.calls) == 2


def test_a_fresh_answer_records_its_own_usage():
    resp = AnthropicLLM(client=stub(reply(tokens=(100, 40)))).assess("s", "u")
    assert resp.recorded == resp.usage and resp.recorded is not resp.usage


def test_a_cache_hit_spends_nothing_but_remembers_what_the_answer_cost(tmp_path):
    llm = CachedLLM(FakeLLM(), tmp_path)
    fresh, hit = llm.assess("s", "u"), llm.assess("s", "u")
    assert fresh.usage == Usage(calls=1, input_tokens=100, output_tokens=20) and fresh.recorded == fresh.usage
    assert hit.usage == Usage(cache_hits=1)  # this call spent nothing
    assert hit.recorded == Usage(calls=1, input_tokens=100, output_tokens=20)  # the answer still cost that to make


def test_an_entry_written_before_usage_was_kept_has_an_empty_record(tmp_path):
    llm = CachedLLM(FakeLLM(), tmp_path)
    llm.assess("s", "u")
    [entry] = list(tmp_path.rglob("*.json"))
    data = json.loads(entry.read_text())
    del data["usage"]
    entry.write_text(json.dumps(data))
    hit = llm.assess("s", "u")
    assert hit.from_cache and hit.recorded == Usage()
    data["usage"] = {"calls": 1, "input_tokens": 7, "mystery": 5, "output_tokens": "many"}  # unknown or malformed fields are ignored
    entry.write_text(json.dumps(data))
    assert llm.assess("s", "u").recorded == Usage(calls=1, input_tokens=7)


def test_is_cached_says_whether_assess_would_be_answered_from_disk(tmp_path):
    llm = CachedLLM(FakeLLM(), tmp_path)
    assert not llm.is_cached("s", "u")
    llm.assess("s", "u")
    assert llm.is_cached("s", "u") and not llm.is_cached("s", "other")
    assert not CachedLLM(FakeLLM(), tmp_path, enabled=False).is_cached("s", "u")  # --refresh ignores the cache


def test_a_salt_keeps_repeated_samples_apart_and_an_empty_salt_keeps_old_keys(tmp_path):
    inner = FakeLLM()
    a, b = CachedLLM(inner, tmp_path, salt="rep0"), CachedLLM(inner, tmp_path, salt="rep1")
    a.assess("s", "u")
    b.assess("s", "u")
    assert len(inner.calls) == 2  # different salts do not share an answer
    assert a.assess("s", "u").from_cache and b.assess("s", "u").from_cache
    assert not CachedLLM(inner, tmp_path).assess("s", "u").from_cache
    # without a salt the key is what it was before salts existed, so existing caches stay valid
    legacy = hashlib.sha256(json.dumps([inner.fingerprint(), "s", "u"], ensure_ascii=False).encode()).hexdigest()
    assert CachedLLM(inner, tmp_path)._key("s", "u") == legacy


def test_the_input_estimate_counts_what_every_call_carries():
    per_call = len(SYSTEM_PROMPT) + len(json.dumps(VERDICT_SCHEMA))
    assert estimate_input_tokens([]) == 0
    assert estimate_input_tokens(["x" * 1000]) == round((per_call + 1000) / CHARS_PER_TOKEN)
    assert estimate_input_tokens(["a", "b"]) == round((2 * per_call + 2) / CHARS_PER_TOKEN)
    assert estimate_input_tokens(p for p in ["x" * 10])  # any iterable
    assert 2.0 < CHARS_PER_TOKEN < 3.5  # code runs near 2.7 characters a token, not the 4 quoted for prose
