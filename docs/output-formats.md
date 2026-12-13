# Output formats

What `smartgrep scan` and `smartgrep eval` write, field by field. Everything here was checked against
real output.

- [A scan's output directory](#a-scans-output-directory)
- [`findings.json`](#findingsjson)
- [Reading the numbers: three numberings](#reading-the-numbers-three-numberings)
- [`report.md`](#reportmd)
- [`results.sarif`](#resultssarif)
- [`triage/<id>.json`](#triageidjson)
- [The raw scan files](#the-raw-scan-files)
- [`eval` output](#eval-output)

The one rule behind all of it: **nothing is deleted**. When the model dismisses a finding it stays in every
output, with the verdict and the reason. A wrong dismissal can only be caught if you can see it.

## A scan's output directory

`smartgrep scan` writes to `--out` (default `smartgrep-out/<name>-<timestamp>/`):

| File | What it is |
|---|---|
| `report.md` | The human-readable report |
| `findings.json` | Everything, as data: sites, steps, call edges, verdicts, per-edge answers |
| `results.sarif` | SARIF 2.1.0 for code-scanning tools |
| `triage/<id>.json` | One file per site that got a prompt: the exact prompt, and what came back |
| `opengrep.json` | Opengrep's raw JSON for the scan |
| `opengrep-bridge.json`, `bridge-rules.yaml` | The stitching scan and the rules it ran, when stitching ran |

`opengrep.json` and `opengrep-bridge.json` can be fed back with `--opengrep-json` and
`--opengrep-bridge-json` to triage again without scanning again.

## `findings.json`

```json
{
  "schema_version": 2,
  "meta":  { ... },
  "sites": [ { ... }, ... ]
}
```

`schema_version` changes when the layout changes incompatibly. Check it before relying on a field.

A **site** is the unit that gets a verdict: one taint path, or one location flagged without a path.
Findings that share a source, a sink and call edges are one path however many rules reported them.

### `meta`

| Key | Meaning |
|---|---|
| `tool`, `version` | `"smartgrep"` and its version |
| `target` | The absolute path that was scanned |
| `opengrep` | The opengrep version (`"saved scan"` when `--opengrep-json` was used) |
| `rules` | Where the rules came from: `source` (`"opengrep-rules"`, `"custom"` or `"saved"`) and a one-line `description`. For the pack also `commit` and `dirs` (the directories used); for custom rules `dirs` (absolute paths) |
| `model`, `effort` | What triaged the sites. `null` on a dry run |
| `started_at`, `duration_s` | When the run started (UTC, ISO 8601) and how long it took |
| `dropped` | Findings removed before grouping, counted by reason: `duplicate`, `category`, `severity`, `cwe`. Empty if none |
| `scan_errors`, `scan_error_samples` | How many per-file errors opengrep reported (parse failures, timeouts), and up to five of them as `{level, type, path, message}` |
| `stitching` | `{"enabled": false}`, or counters: `callees` (functions that hold a flagged operation and get their data from elsewhere), `bridge_rules`, `bridge_flows`, `bridge_errors`, `stitched_paths`, and when they happened `already_reported` (joins dropped as duplicates of a reported sink), `capped_names` (generic names that hit the per-name cap) and `truncated` |
| `reconciled` | How many answers were adjusted to agree with the model's own evidence (see [`assessment`](#assessment)) |
| `usage` | What *this run* spent: `calls`, `cache_hits`, `input_tokens`, `output_tokens`, `cache_read_tokens`, `cache_write_tokens`. A cache hit costs nothing. `cache_hits` counts SmartGrep's own response cache; the two `cache_*_tokens` are the API's prompt-caching counters |
| `propagated` | Sites rejected without a call because their taint source had been judged not attacker-controlled |
| `dry_run` | Whether the model was skipped |
| `counts` | Sites per `bucket` (below), every bucket present |
| `stitched` | `total` stitched sites, and how many are in each bucket that occurs |

### A site

| Key | Meaning |
|---|---|
| `id` | 12 hex digits, derived from the member findings. It names `triage/<id>.json` |
| `kind` | `"path"` for a taint path, `"pattern"` for a location flagged without one |
| `path`, `line`, `end_line` | Where the report points: the sink (relative to the scan root) |
| `cwe` | The weakness, such as `"CWE-78"`, or `null` |
| `severity` | The highest severity among the findings: `ERROR`, `WARNING` or `INFO` |
| `stitched` | `true` if the path was assembled across files by function name |
| `bucket` | Which section of the report it is in (below) |
| `status` | `triaged`, `prefiltered`, `not_triaged` or `error` |
| `reason` | Why the site has the status it has, for everything but `triaged` |
| `assessment` | The model's verdict, or `null` if it was never judged |
| `steps` | The path, in data-flow order. Empty for a pattern site |
| `edges` | The call edges of a stitched path. Empty otherwise |
| `findings` | The findings that make up the site |

**`bucket`** is derived from the verdict, or from the status when there is none:

| `bucket` | When |
|---|---|
| `likely_real` | The model said `true_positive` |
| `needs_review` | The model said `uncertain`, or a `true_positive` was downgraded because the model's own evidence contradicted it |
| `dismissed` | The model said `false_positive` |
| `prefiltered` | Skipped by the path heuristic: the sink or the source is in a test, vendored, generated or minified file. `reason` says which |
| `not_triaged` | Left out on purpose or aborted: `"dry run"`, `"over the --max-sites limit (N)"`, or `"aborted: ..."` after a fatal API error |
| `error` | The request for this site failed. `reason` has the message |

**`steps[]`** entries are `{"kind", "path", "line", "text"}`. `kind` is one of:

| `kind` | Meaning |
|---|---|
| `source` | Where attacker-controlled data enters |
| `var` | A variable the value flows through |
| `call` | A call the value passes through: one that opengrep followed inside a file, or the call site of a stitched path |
| `entry` | The first line of the callee, on a stitched path only |
| `sink` | The flagged operation |

**`edges[]`** entries are `{"call_index", "entry_index", "callee", "candidates"}`. The two indexes are
positions in `steps` (counting from 0). `candidates` is how many flagged functions in the scan share the
callee's name: more than one means the join is ambiguous.

**`findings[]`** entries are `{"uid", "rule", "severity", "confidence", "cwe", "message", "line", "end_line", "stitched"}`.
A stitched finding's `rule` is `stitched:<the pack rule it was derived from>`.

### `assessment`

```json
{
  "verdict": "true_positive",
  "confidence": "high",
  "explanation": "The Flask request arg 'host' (line 26) is concatenated ... so shell metacharacters in host can inject commands.",
  "source_is_false_positive": false,
  "sink_is_false_positive": false,
  "neutralized_at_step": 0,
  "edges": [],
  "origin": "llm",
  "model": "claude-sonnet-5-5"
}
```

| Key | Meaning |
|---|---|
| `verdict` | `true_positive`, `false_positive` or `uncertain` |
| `confidence` | `high`, `medium` or `low` |
| `explanation` | One to three sentences justifying the verdict. If SmartGrep changed the answer, the reason is appended as `[SmartGrep: ...]` |
| `source_is_false_positive` | The model judged the taint source not attacker-controlled. When it does, other paths fed only by that source are rejected without a call |
| `sink_is_false_positive` | The model judged the flagged operation harmless in this context |
| `neutralized_at_step` | The step at which the value stops being dangerous, `0` if it reaches the sink intact. **Numbered as in the prompt**, see below |
| `edges` | For a stitched path, one entry per call edge: `{"edge", "resolves_to_callee", "call_site_reachable", "taint_preserved", "note"}`, each answer `yes`, `no` or `unsure` |
| `origin` | `llm` (a fresh call in this run), `cache` (replayed from the response cache) or `propagated` (rejected without a call) |
| `model` | The model that answered. `null` when `origin` is `propagated` |

A verdict is checked against the model's own evidence before it is stored. A `true_positive` that comes
with a `no` on any call edge, or that names a step where the value is neutralized, is a contradiction. It
is downgraded to `uncertain` with low confidence, not flipped to `false_positive`, because a person
should look at it. Missing or `unsure` edge answers cap the confidence at `medium`.

## Reading the numbers: three numberings

Three kinds of number appear in a site and an assessment. They do not mean the same thing:

| Field | Counts | From |
|---|---|---|
| `edges[].call_index`, `edges[].entry_index` | Positions in this site's `steps`, from 0 | `findings.json` |
| `assessment.edges[].edge` | Positions in this site's `edges`, from 1 | The prompt's "Edge N" |
| `assessment.neutralized_at_step` | **Step numbers in the prompt**, from 1 | The prompt's numbered "Path" list |

The prompt shows one step per source line, so steps that share a line are merged, and a path of more than 40
distinct locations is thinned. Its numbers are therefore usually *lower* than the length of `steps`. For
example, a path with 8 entries in `steps` can be shown to the model as 6 numbered steps. To see which line a
`neutralized_at_step` refers to, read the numbered list in the `prompt` field of `triage/<id>.json`.

## `report.md`

A summary table, then one section per bucket in the order a reader should look at them:

1. **Summary**: counts per bucket, how many stitched paths there are, calls, cache hits and tokens.
2. **Likely real** and **Needs human review**: a block per site with the severity, CWE, confidence, the
   model's explanation, the step where the value is neutralized (if any), the path as
   `source → sink (N steps)`, for a stitched path the files it crosses and a table of the three answers per
   call edge, and the rules that fired.
3. **Dismissed by the LLM**: a table of location, CWE and the model's reason, tagged `stitched` or
   `propagated` where that applies. These are listed so that a wrong dismissal can be caught.
4. **Skipped before the LLM**, **Not triaged**, **Errors**: one line per site with its reason.

If opengrep reported scan errors, the report says how many.

## `results.sarif`

[SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html), validated against the
official schema in the tests.

- **One SARIF result per finding, not per site.** A path reported by three rules appears three times.
  Every result carries its site's verdict under `properties.smartgrep`, so group on
  `properties.smartgrep.site` to get one entry per site.
- `tool.driver.rules` lists each rule once (`id`, a `shortDescription` cut to 200 characters, the severity as
  `defaultConfiguration.level`, and `tags` of `security` plus the CWEs). `level` is `error`, `warning` or
  `note` for `ERROR`, `WARNING` and `INFO`.
- `locations` are relative: the `uri` is relative to `%SRCROOT%`, which `originalUriBaseIds` sets to the
  scanned directory as a `file://` URI. Columns are included when known.
- `fingerprints."matchBasedId/v1"` is the finding's `uid`.
- A taint finding has a `codeFlows` entry whose thread flow lists every step as `<kind>: <text>`.
- `properties.smartgrep` holds `site`, `kind`, `bucket`, `status`, `stitched`, the `reason` if there is
  one, and for a judged site the `verdict`, `confidence`, `explanation`, `origin`, `model`,
  `neutralized_at_step` and `edges`.
- **Dismissals are suppressions, never deletions.**

  | Site | `suppressions` entry |
  |---|---|
  | The model said `false_positive` | `{"kind": "external", "status": "underReview", "justification": "Dismissed by LLM triage: ..."}`. *Under review* means a model suggested it and no person has agreed |
  | Skipped by the path heuristic | `{"kind": "external", "status": "accepted", "justification": "Skipped by SmartGrep: ..."}`. *Accepted* because that is a configured policy |

  A tool that hides suppressed results will therefore hide the dismissed sites. One that shows them with
  their status lets a person confirm or reject each model suggestion.

## `triage/<id>.json`

One file per site that was given a prompt (a prefiltered site has none). It is how you check what the model
was shown:

```json
{
  "site": "058b2967da65",
  "location": "app.py:36",
  "kind": "path",
  "stitched": false,
  "status": "triaged",
  "prompt": "# Taint path to triage: sink at app.py:36\n\nFlagged by 1 rule: ...",
  "assessment": { ... },
  "error": null
}
```

`assessment` is `null` until the site is judged, and `error` holds the message when the status is `error`.
The prompt contains your code, so these files should be treated as sensitive as the code itself. A dry run
writes them too, with `"assessment": null`.

## The raw scan files

`opengrep.json` is opengrep's own `--json` output for the scan; `opengrep-bridge.json` is the same for the
bridge scan that stitching ran, and `bridge-rules.yaml` holds the rules it ran. They are not SmartGrep's
format and are stored as received, so that a scan can be triaged again later.

## `eval` output

`smartgrep eval` writes `results.json` and `report.md` to its `--out` directory
(`smartgrep-out/eval-<benchmark>-<timestamp>/`).

`report.md` explains the metrics and then gives the comparison tables, a per-case table, what triage did by
kind of site, where the labels and the analyzer disagree, the sites triage got wrong, and the noise between
repeats if there were any.

`results.json` stores the labelled sites, not the metrics. Metrics are computed from them whenever they are
needed, so `smartgrep eval --show results.json` can render a corrected report without a model call.

```json
{
  "schema_version": 1,
  "benchmark": "starter",
  "description": "...",
  "dry_run": false,
  "repeats": 1,
  "meta":  {"opengrep": "1.26.0", "rules": "...", "duration_s": 12.7, "planned_calls": 11},
  "cases": [{"id": "py-cmdi", "description": "...", "vulnerabilities": 6, "decoys": 1}],
  "runs": [
    {
      "config": {"model": "claude-sonnet-5-5", "effort": "medium", "context_lines": 5,
                 "whole_function_lines": 40, "stitch": true, "max_tokens": 8192},
      "repeat": 0,
      "cases": [
        {"case_id": "py-cmdi", "vulnerabilities": ["through-helpers", "..."],
         "usage": {}, "recorded": {}, "seconds": 3.2, "planned_calls": 6, "prompt_chars": 0,
         "stitch": {}, "dropped": {}, "records": [ { ... } ]}
      ]
    }
  ]
}
```

- `cases[].vulnerabilities` and `decoys` are counts; `runs[].cases[].vulnerabilities` are the ids of the
  vulnerabilities the case labels.
- `usage` is what the run spent (cache hits are free); `recorded` is what the answers cost when they were
  generated, which does *not* drop to zero when a run is replayed from the cache. Costs in the report use
  `recorded`.
- Each `records[]` entry is one reported site: `id`, `kind`, `stitched`, `path`, `line`, `cwe`, `severity`,
  `status`, `verdict`, `confidence`, `explanation`, `origin`, `neutralized_at_step`, `edges`, the ids of the
  `vulnerabilities` and `decoys` it matched, its `outcome` (`tp`, `decoy` or `unlabelled`), whether it is
  `ambiguous` (matched both a vulnerability and a decoy), the `rules` that fired and a one-line `summary`.
- A different `schema_version` is refused when reading results back.

## Reading the output with a script

```python
import json

data = json.load(open("smartgrep-out/repo-20260101-120000/findings.json"))
assert data["schema_version"] == 2

# Sites the model believes are real
for s in data["sites"]:
    if s["bucket"] == "likely_real":
        print(f'{s["path"]}:{s["line"]}  {s["cwe"]}  {s["assessment"]["explanation"]}')

# Check the dismissals: what the model threw away, and why
for s in data["sites"]:
    if s["bucket"] == "dismissed":
        print(f'{s["path"]}:{s["line"]}  {s["assessment"]["explanation"]}')
```

```python
import json

sarif = json.load(open("smartgrep-out/repo-20260101-120000/results.sarif"))

# SARIF has one result per finding. Group on the site to count sites.
bucket_of = {}
for r in sarif["runs"][0]["results"]:
    meta = r["properties"]["smartgrep"]
    bucket_of[meta["site"]] = meta["bucket"]

# Results a model dismissed that are still waiting for a person to agree
for r in sarif["runs"][0]["results"]:
    for sup in r.get("suppressions", []):
        if sup["status"] == "underReview":
            loc = r["locations"][0]["physicalLocation"]
            print(r["ruleId"], loc["artifactLocation"]["uri"], loc["region"]["startLine"])
```
