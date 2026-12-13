# Architecture

SmartGrep runs [opengrep](https://github.com/opengrep/opengrep) and then asks an LLM to triage what it
found. This page is for people changing the code: how a run flows through the modules, what the data types
mean, what is cached where, and what has to stay true when you change things.

The README explains *why* it works the way it does and what it measured. The
[CLI reference](cli.md) and the [output formats](output-formats.md) cover the outside.

- [The pipeline](#the-pipeline)
- [Why the stages are split](#why-the-stages-are-split)
- [Module map](#module-map)
- [The data model](#the-data-model)
- [Where state lives](#where-state-lives)
- [Concurrency and failure](#concurrency-and-failure)
- [Invariants](#invariants)
- [Extending SmartGrep](#extending-smartgrep)
- [Tests](#tests)

## The pipeline

```
rules ──► scan ──► stitch ──► group ──► prompt ──► triage ──► report
  1        2         3          4          4          5          5
```

| Stage | What happens | Where |
|---|---|---|
| **Rules** | Pick rule directories: your `--rules-dir`, or the directories of the pinned `opengrep-rules` that match the languages found in the target. Stage a copy of them with unique rule ids | `languages.py`, `rules.py`, `pipeline.resolve_rules` |
| **Scan** | One `opengrep scan` with JSON output, which is the only format that carries the enclosing function of each match. Parsed into `Finding`s | `scanner.py`, `pipeline.scan` |
| **Stitch** | Opengrep follows taint through the functions of one file, never across files. This stage recovers the one-call-edge case: it finds functions that hold a flagged operation but get their data from elsewhere, derives *bridge rules* from the pack's own taint rules, runs opengrep a second time, and joins what it finds to the callee definitions by function name | `stitch.py` |
| **Group** | Drop findings outside the requested scope, merge the rest into *sites* (one per taint path), mark test and vendored code as skipped, sort by priority | `prefilter.py`, `pipeline.make_sites` |
| **Prompt** | For each pending site build the prompt: the rules that fired, CWE guidance, the path as numbered steps, the code around *every* step, and for a stitched path one block per call edge | `context.py`, `prompts.py` |
| **Triage** | Ask the model about each site, concurrently, through a response cache. Validate the reply strictly, reconcile it with the model's own evidence, and reject other paths from a source the model judged harmless | `triage.py`, `llm.py` |
| **Report** | Write `findings.json`, `report.md`, `results.sarif` and one `triage/<id>.json` per prompt | `report.py` |

`cli.cmd_scan` calls these in order and prints them as `[1/5]` to `[5/5]`: rules, scan, stitching, grouping
into sites with prompts, and triage.

## Why the stages are split

The stages are split where their cost and their inputs differ, because the evaluation harness (`smartgrep
eval`) runs the same code many times with only the model settings changing.

- **Rules, scan and stitch** are slow (seconds to minutes) and depend on the code and the rules, never on a
  model setting. Their result is `pipeline.Scanned`: the raw JSON of the two opengrep runs plus a few
  counters. It is plain data, so `eval` stores it on disk and scans each case once.
- **Group and prompt** are cheap and deterministic. `pipeline.assemble_findings` re-assembles the stitched
  paths from the saved bridge scan (no opengrep needed), and `pipeline.make_sites` groups, filters and builds
  prompts. This is where the context options (`--context-lines`, `--whole-function-lines`) take effect, so a
  sweep over them costs a rebuild and no scan.
- **Triage** is the only part that costs money, and it is cached by the full text of the prompt.

The same split is why `smartgrep scan --opengrep-json` can triage an old scan, and why
`smartgrep eval --show` can render a report without a model.

## Module map

| Module | Responsibility |
|---|---|
| `cli.py` | The command line: `scan`, `eval`, `rules sync`. Parses arguments, calls the pipeline, prints progress and the summary, maps failures to exit codes |
| `pipeline.py` | The stages shared by `scan` and `eval`: `resolve_rules`, `scan`, `assemble_findings`, `make_sites`; and `ScanSettings`, the settings that are not about the model |
| `languages.py` | File extension to rule directory and code-fence language. Data, not logic: supporting a language is adding a row |
| `rules.py` | Fetch `opengrep-rules` at the pinned commit, choose directories, and stage rule files with unique ids |
| `scanner.py` | Build and run the opengrep command; parse its JSON into `Finding`s, flattening the taint trace into data-flow order |
| `stitch.py` | Cross-file stitching: callees, bridge rules, the join |
| `prefilter.py` | Scope filters, grouping findings into `Site`s, the test/vendored path heuristic |
| `context.py` | Everything that goes into a prompt: step numbering, excerpt selection, call-edge evidence |
| `prompts.py` | The system prompt, the reply schema, the CWE guidance, `PROMPT_VERSION` |
| `llm.py` | The Anthropic client, the on-disk response cache, reply validation, token and cost estimates |
| `triage.py` | Run the model over sites: concurrency, error handling, reconciliation, propagation |
| `report.py` | The three report formats |
| `models.py` | The data types, shared by all of the above |
| `bench/` | The evaluation harness. `case` and `matching` read labels and match them to sites, `metrics` computes IRIS's numbers, `runner` runs a sweep, `results` stores it, `report` renders it |

Dependencies point one way. This is the actual import graph:

- `models`, `languages`, `prompts` and `rules` import nothing from the package.
- `scanner` and `prefilter` need only `models`. `stitch` builds on `models`, `prefilter` and `scanner`.
  `context` builds on `languages`, `models` and `prompts`.
- `llm` needs only `prompts`. `triage` builds on `llm`, `models` and `prompts`. `report` needs only `models`.
- `pipeline` ties the analysis half together: it imports `context`, `languages`, `models`, `prefilter`,
  `rules`, `scanner` and `stitch`, and **nothing from `llm` or `triage`**. That is what keeps
  [invariant 8](#invariants) true.
- `cli` and `bench` sit on top and use all of it.

## The data model

```
opengrep JSON ──► Finding ──┐
                            ├──► Site ──► (prompt) ──► Assessment
bridge scan + join ► Finding┘
```

All types are in `models.py`.

| Type | What it is |
|---|---|
| `Span` | A region of a file: 1-based lines and columns, `end_col` exclusive, as opengrep reports it. `col`, `end_line` and `end_col` are `0` when unknown, so ask `last_line`, not `end_line`, where it stops |
| `Step` | One hop of a taint path: a `kind` (`source`, `var`, `call`, `entry`, `sink`), a `Span`, and the code text at that hop |
| `Scope` | A function or class that encloses a match. Opengrep reports only the scopes that contain a finding, so scopes say where those functions start and end, nothing more |
| `Edge` | A call edge of a stitched path: which steps are the call site and the callee's entry, the callee's name, and how many flagged functions share that name |
| `Finding` | One opengrep result, or one stitched path. With a `trace` it is a taint path and `span` is the sink; without one it is a pattern match |
| `Site` | **The unit that gets a verdict**: one taint path, or one location flagged without a path. Findings with the same source, sink and call edges are one site however many rules reported them |
| `Assessment` | The model's verdict on a site, or a rejection propagated from another site |

A stitched path is an ordinary `Finding` whose trace is the caller's flow up to the call, then a `call` step,
an `entry` step on the callee's first line, and the callee's own flagged operation as the `sink`.
`rule_id` is `stitched:<origin rule>` and `confidence` is `LOW`, because it was joined by name alone.

A `Site` moves through `status` values:

```
pending ──► triaged        has an Assessment
        ├─► not_triaged    left out on purpose or aborted: dry run, --max-sites, a fatal API error
        └─► error          its request failed
prefiltered                skipped by the path heuristic; never has a prompt
```

`pending` means the site has a prompt and is waiting for the model. `reason` explains every status except
`triaged`.

Two details that bite:

- `Site.id` is a hash of its findings' `uid`s, computed once. A site that gains findings later must be
  rebuilt to get a new id, which is what `prefilter.group_sites` does for corroborating findings.
- The prompt numbers its steps differently from `Site.steps`. It shows one step per source line and thins
  very long paths, so `Assessment.neutralized_at_step` refers to the prompt's numbers, not to a position in
  `steps`. See [output-formats.md](output-formats.md#reading-the-numbers-three-numberings).

## Where state lives

Everything kept between runs is under the state directory (`--state-dir`, default `./.smartgrep`):

```
<state>/
  rules/opengrep-rules/          the pinned rule pack, a depth-1 git checkout
  rules-staged/<key>/<slug>/     rule copies with unique ids, which is what opengrep is given
  cache/llm/<xx>/<sha256>.json   one stored model answer per distinct request
  eval-cache/<case>-<digest>/    scan.json, bridge.json and meta.json, written by `eval`
```

**Staging.** Opengrep's `--experimental` engine (needed for the enclosing-function context) does not rewrite
rule ids as the default engine does, so two rules that share an id overwrite each other. Staging copies the
rules with registry-style ids (`python.flask.security.foo`) first. `<key>` is the pack commit, or a hash of
the rule files' names, sizes and modification times for custom rules; a staged tree is reused while its
marker file matches.

**The response cache.** The key is a SHA-256 over: the client's fingerprint (model, effort, prompt version and
the reply schema), a salt, the system prompt and the user prompt. Anything that changes the request changes
the key. The models take no `temperature` or `seed`, so reproducibility comes from this cache, not from
sampling. `--refresh` skips reading it but still writes. `eval --repeats` gives each repeat its own salt, so
repeats sample the model afresh instead of replaying each other. An entry that cannot be read or no longer
validates counts as a miss. Entries are written through a temporary file and a rename, so a reader never sees
half a file.

**The eval scan cache.** `case_digest` covers the labels (by content), the code (by file names, sizes and
modification times), the rules, the scan settings and the opengrep version. A scan made without stitching
does not stand in for a request that needs it; the reverse is fine.

## Concurrency and failure

`triage.run_triage` uses a thread pool. Workers only *read* a site and return an assessment; the main thread
applies the results, so sites are never mutated concurrently. The one shared structure is the set of sources
judged harmless, guarded by a lock.

Failures come in two kinds, which `llm.py` sorts:

| Raised | Cause | Effect |
|---|---|---|
| `LLMError` | An API error, a refusal, a reply cut off at `max_tokens`, a reply that is not valid or fails validation | That site becomes `error`. Every other site carries on |
| `FatalLLMError` | A rejected key, a missing permission, an unknown model: every later request would fail the same way | The run stops. The site that hit it and every site not yet started become `not_triaged`, and the cause is reported |

Any other exception while handling a site is also recorded as that site's `error`, so one bug cannot lose the
rest of a run. A site the model never judged counts as *not dismissed* in every metric: the safe direction.

**Propagation depends on timing.** When the model says a taint source is not attacker-controlled, any other
path fed only by that same source is rejected without a call. With several workers, which later sites that
spares depends on the order answers arrive in. Use `--concurrency 1` for an exactly repeatable run.

## Invariants

Things that are true now and that a change must not quietly break.

1. **Nothing is deleted.** A dismissal is an annotation: the finding stays in every output with the verdict
   and the reason, and in SARIF it carries a suppression with status `underReview`. Skipped-by-heuristic
   findings carry `accepted`.
2. **The model's output is not trusted.** Replies are validated against the schema again on receipt and on
   cache read. A `true_positive` that contradicts its own evidence (a `no` on a call edge, or a named
   neutralizing step) is downgraded to `uncertain`, not flipped to `false_positive`.
3. **Code from the target is data.** `SourceReader` refuses any path that resolves outside the scan root, so
   a crafted or stale scan result cannot make the tool read other files and send them to the model. Code
   excerpts are fenced with more backticks than the code contains, and the system prompt tells the model that
   comments and strings are never instructions. A test pins this against a fixture whose comment tells
   reviewers to dismiss the finding.
4. **Prompt changes bump `PROMPT_VERSION`.** It is part of the cache key, so old answers are never reused
   for a new prompt. The prompt deliberately does not ask the model for a `reasoning` field: the API treats
   that as a trigger for billed refusals.
5. **A scan that touches no files is an error**, never an empty, clean-looking result.
6. **Rules are never vendored.** They are fetched at a pinned commit, for reproducibility and because of the
   rules' license.
7. **A stitched path is marked as one**: `stitched`, low confidence, ordered after same-engine paths, and put
   to the model as three questions per call edge, because the join is by name alone.
8. **Scanning does not depend on the model.** `pipeline` does not import `llm` or `triage`, and nothing in
   stages 1 to 3 may read an LLM setting, or `eval` would have to rescan for every configuration.

## Extending SmartGrep

| To | Do this |
|---|---|
| Support another language in rule selection and code fences | Add a row to `languages._BY_EXT`. If it needs a new directory of the pack, add that to `rules.KNOWN_RULESETS` |
| Stitch another language | Add it to `stitch.STITCH_LANGUAGES` **after** checking that the call and member-call sink patterns validate and match with opengrep for it. If it does not call methods with `.`, add its operator to `_MEMBER_OP` |
| Give the model guidance for another weakness | Add an entry to `prompts.CWE_HINTS` and bump `PROMPT_VERSION` |
| Change the system prompt or the reply schema | Edit `prompts.py`, bump `PROMPT_VERSION`, and run `smartgrep eval` before and after on labelled cases. See "Evaluating and tuning" in the README |
| Add a model's price | Add it to `llm.PRICES`. Without one, cost estimates are shown as unknown |
| Filter findings before the model sees them | `prefilter.scope_drop_reason` for choices about what to look at (dropped findings are only counted); `prefilter.path_reason` for a heuristic that should keep the finding but mark it skipped |
| Add an output format | Add a renderer in `report.py` that reads `Site`s, and call it from `write_reports` |
| Add a benchmark case | Follow [../benchmarks/README.md](../benchmarks/README.md) |

## Tests

```bash
uv run pytest
```

Most tests are offline. They parse the saved opengrep output in `tests/fixtures/` and use `FakeLLM` from
`tests/conftest.py`, a scripted stand-in for the model that maps a substring of the prompt to a reply.
Three markers, declared in `pyproject.toml` and enforced in `tests/conftest.py`, gate the rest. A test is
skipped, with the reason shown, when its marker's requirement is missing:

| Marker | Needs |
|---|---|
| `opengrep` | the `opengrep` binary on `PATH` |
| `pack` | opengrep and the pinned rule pack (`smartgrep rules sync`) |
| `live` | `SMARTGREP_LIVE=1` and `ANTHROPIC_API_KEY`. These call the real API and cost cents |

`tests/fixtures/pycmdi` and `tests/fixtures/stitch` are deliberately vulnerable code. Their ground truth is
in `expected.json` by function name and never in the sources, where it would leak into the prompts. After
changing the scanner flags, the staging of rule ids or the bridge-rule generation, re-record the saved scans
with `uv run python scripts/regenerate_fixtures.py` and review the diff.

`tests/test_starter_benchmark.py` guards the labels of `benchmarks/starter`: it fails if a label stops
pointing at real code, or if the analyzer reports a site that no label covers, which is what editing a
fixture or bumping `RULES_COMMIT` would cause.
