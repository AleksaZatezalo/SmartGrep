# SmartGrep

Run [opengrep](https://github.com/opengrep/opengrep), then have an LLM triage what it finds. It is
a port of the approach in [IRIS](https://github.com/iris-sast/iris) (LLM-assisted static analysis,
ICLR 2025) from CodeQL to opengrep: the analyzer finds taint paths, the model judges each one.

```
opengrep scan ──► stitch across files ──► group into taint paths ──► LLM verdict per path ──► report
 (1 run, pack      (bridge rules,          (prefilter, dedupe)        (code around every step,   (md, json,
  rules)            2nd run)                                          edge checks for joins)      sarif)
```

## Quick start

SmartGrep runs [opengrep](https://github.com/opengrep/opengrep), it does not bundle it, so opengrep must be on your
`PATH` (or given with `--opengrep-bin`). You also need `git` (the first run fetches the rules) and an Anthropic API key,
except for `--dry-run`.

```bash
uv sync
export ANTHROPIC_API_KEY=...

uv run smartgrep scan path/to/repo --dry-run   # builds every prompt, prints a token estimate, calls nothing
uv run smartgrep scan path/to/repo             # full run
```

The first run fetches `opengrep/opengrep-rules` at a pinned commit into `./.smartgrep/` and picks the
rule directories that match the languages it finds. Output goes to `smartgrep-out/<name>-<time>/`:

| File | What it is |
|---|---|
| `report.md` | Likely real, needs review, dismissed (with reasons), skipped, errors |
| `findings.json` | Everything: steps, call edges, verdicts, per-edge answers |
| `results.sarif` | SARIF 2.1.0. LLM dismissals are `suppressions` with status `underReview`, never deletions |
| `triage/<id>.json` | The exact prompt each site was given and what came back |
| `opengrep.json`, `opengrep-bridge.json`, `bridge-rules.yaml` | Raw scan output and the generated bridge rules |

Useful flags: `--model` (default `claude-sonnet-5-5`), `--effort` (default `medium`), `--max-sites N`
(cost cap, highest priority first), `--min-severity`, `--cwe CWE-78` (only that weakness, repeatable),
`--no-stitch`, `--refresh` (ignore the cache), `--context-lines` and `--whole-function-lines` (how much code the
model sees, below), `--rules-dir DIR` (your own rules instead of the pack). Responses are cached on disk by
model, effort, prompt version and prompt text, so reruns are free. Every option, and the environment variables that
change the defaults (`SMARTGREP_STATE_DIR`, `SMARTGREP_MODEL`, `SMARTGREP_EFFORT`), are in [docs/cli.md](docs/cli.md).

## Documentation

| | |
|---|---|
| [docs/cli.md](docs/cli.md) | Every command, option, environment variable and exit code |
| [docs/output-formats.md](docs/output-formats.md) | What each output file contains, field by field, and how to read it from a script |
| [docs/architecture.md](docs/architecture.md) | How the pipeline fits together, where state lives, and what to keep true when changing the code |
| [benchmarks/README.md](benchmarks/README.md) | The evaluation case format and how to write labels |

## How the triage works

The unit of triage is a **taint path**. Findings that share source, sink and call edges are one path
however many rules reported them; pattern-only findings on the sink ride along as corroboration. A
location flagged without a path is triaged as a single excerpt.

For each path the model gets:

1. The rules that fired and a CWE-specific hint.
2. The path as numbered steps from source to sink.
3. **Code around every step**, not only the source and sink: one excerpt per file, each marked line
   labelled with its step number, enclosing signatures included, shrunk to a budget before anything is dropped.
4. For stitched paths, one block per call edge (see below).

It answers with a verdict (`true_positive`, `false_positive`, `uncertain`), a short explanation that
justifies it, `neutralized_at_step`, and per call edge three yes/no/unsure answers. The model is not asked for
a `reasoning` field: the API documents that as a trigger for billed `reasoning_extraction` refusals,
and the model already reasons internally. A verdict that contradicts its own evidence (true positive
with an edge answered "no", or with a step named as neutralizing) is downgraded to `uncertain` and says so.

### Stitched paths

Opengrep's open-source engine follows taint through functions in one file but never across files
(`test_cross_file_taint_is_a_known_blind_spot` pins this). IRIS gets whole-repository flow from CodeQL;
here it is recovered for the one-call-edge case:

1. **Callees**: functions that contain a flagged operation but get their data from elsewhere.
2. **Bridge rules**: each taint rule of the pack whose CWE matches is copied with its sources, propagators
   and sanitizers kept and its sinks replaced by "a call to one of those functions". The pack's own
   source knowledge is reused (221 of its 239 taint rules qualify: ten languages, led by JavaScript, Python and Ruby).
3. A second opengrep run finds source → call flows in the caller's file.
4. Each is joined to the callee definitions of that name in other files.

The join is by function name, so it over-approximates, and that is where the noise is. So a stitched path
is put to the model as three questions per edge: does the call **resolve** to this function (imports,
namespaces, same-named functions), is the call site **reachable** with the tainted argument, is
**taint preserved** through the callee to the flagged operation. Any "no" makes it a false positive. Joins
that land on a sink opengrep already reported are dropped as duplicates, and a single function name is
capped, so generic names like `get` cannot flood the run.

## Evaluating and tuning

`smartgrep eval` runs labelled cases through the same pipeline as `scan` and scores opengrep alone against
opengrep plus triage with IRIS's metrics (#Detected, AvgFDR, AvgF1), plus what triage did to the real and the
false sites. It is how model, effort and context size should be chosen: against code where you know the answer.

```bash
uv run smartgrep eval benchmarks/starter --dry-run     # the analyzer alone: no API key, no cost
uv run smartgrep eval benchmarks/starter               # and with triage at the default settings
uv run smartgrep eval benchmarks/starter --model claude-sonnet-5-5 --model claude-haiku-5-5 \
    --context-lines 5 --context-lines 25               # every combination: four configurations
uv run smartgrep eval benchmarks/starter --repeats 3   # sample the model afresh, to measure its noise
uv run smartgrep eval --show smartgrep-out/eval-.../results.json   # re-render a report; calls nothing
```

Repeat `--model`, `--effort`, `--context-lines`, `--whole-function-lines` to sweep; `--stitch both` compares with and
without cross-file stitching. Before spending anything it prints how many *new* model calls the sweep needs
and refuses to start above `--max-calls` (default 200); answers already cached are free and are not counted.
Scans are cached per case (`--rescan`), answers are cached as in `scan`, and results keep the labelled sites rather than
the metrics, so a fixed metric or report re-renders without a model call. Cost is estimated from the tokens in the stored answers
and list prices, so it does not drop to zero when a run is replayed.

The case format, how labels match sites, and the authoring loop are in [benchmarks/README.md](benchmarks/README.md).
`benchmarks/starter` has eight small projects (Python, JavaScript, Java, Go, PHP): 59 sites, 31 real and 28 look-alikes.

### What it showed on the starter benchmark

Default settings (medium effort, 5 lines around each step, whole functions up to 40 lines), the sites that are not dismissed:

| | detected | AvgFDR | AvgF1 | sites | real | safe | real kept | safe removed | cost |
|---|---|---|---|---|---|---|---|---|---|
| opengrep alone | 8/8 | 47.1% | 0.68 | 59 | 31 | 28 | | | |
| + triage, Sonnet 5.5 | 8/8 | 7.5% | 0.95 | 34 | 31 | 3 | 31/31 | 25/28 | $0.46 |
| + triage, Haiku 5.5 | 8/8 | 7.5% | 0.95 | 34 | 31 | 3 | 31/31 | 25/28 | $0.03 |

- **Both models keep every real site and dismiss 25 of 28 look-alikes.** One of the three left over is `uncertain` for
  a good reason: the guard is a helper whose body is not in the prompt. The other two are in `py-long`, below. Counting
  only `true_positive` as reported, Sonnet keeps 31 of 31 real sites and Haiku 29 of 31 (it calls two `uncertain`).
- **Haiku matched Sonnet at a seventeenth of the cost** (about $0.0005 against $0.008 per site; about 3,000 input
  and 190 output tokens per answer). That is a reason to try it on your own code, not a ranking: both are near the ceiling here.
- **Effort made no difference for Sonnet** on the first 54 sites: `low` and `medium` gave identical results and the same tokens (about
  3,000 in and 190 out per answer, so the input dominates the cost). Haiku at `low` left one more look-alike undismissed and wrote fewer tokens (212 against 319 per answer).
- **Context size matters only for long functions.** A function of 40 lines or fewer is shown whole whatever
  `--context-lines` says, so seven of the eight cases did not change. In `py-long` (handlers of 50 to 61 lines; the guard of two of the
  three safe ones is 12 and 14 lines from the nearest step) the default window dismissed 1 of 3 with both models, the one whose check follows
  a step directly; `--context-lines 25` or `--whole-function-lines 120` dismissed 3 of 3, for about 19% more cost on that case.
- **Noise was not a factor here.** Sonnet twice and Haiku three times over all 59 sites: no verdict changed.

What the harness found about the tool, which is why it exists: with the guard in elided lines, both models answered
`true_positive` with high confidence (in one handler, that `label` was concatenated unquoted, when the `shlex.quote` call was in the elided lines),
although the system prompt says to answer `uncertain` when the verdict hinges on code that is not shown. The excerpt marks the gap with a bare
`...` the prompt never explains, and `true_positive` is defined as "nothing *shown* neutralizes it". Both are candidates for a prompt change, and `eval`
is how to test one (bump `PROMPT_VERSION`, rerun, compare). The defaults are unchanged: three hand-written decoys are not enough to retune them.
If your code has long handlers, try `--whole-function-lines 80` on your own labelled cases.

These numbers show that the harness works and that the defaults do not break on a spread of known cases. They are not an accuracy
claim: the code and the labels have one author, and IRIS's manual check of real findings still found about 46% false positives after triage.

## Where it differs from IRIS

| IRIS | SmartGrep |
|---|---|
| CodeQL whole-program data flow | opengrep intra-file taint plus stitching for one cross-file call edge |
| LLM infers sources and sinks, generates CodeQL specs (stages 1–5) | **Not ported.** Rules come from `opengrep-rules`; bridge rules are generated from them |
| Source and sink snippets, ~10 sampled steps as one line each | Code around every step (a deliberate deviation; the paper found more context can hurt, so windows are small and budgeted) |
| One yes/no verdict | Verdict, justification, neutralizing step, per-edge answers |
| Drops filtered paths from the SARIF | Keeps them, annotated |
| Evaluation on CWE-Bench-Java | `smartgrep eval` with the same metrics on cases you label, and a small hand-written starter benchmark. CWE-Bench-Java itself is not wired in |

## Things worth knowing

- **Opengrep quirks it works around.** `--experimental` (needed for enclosing-function context) silently
  scans nothing when the scan root sits under a default-ignored directory such as `tests/` inside a git
  repo, so the project root is pinned and `.gitignore` is reproduced from git. It also stops rewriting rule
  ids, so rules sharing an id overwrite each other: in the pack, the Kubernetes and docker-compose
  `seccomp-confinement-disabled` rules collide and one never fires. Rule files are therefore staged with
  unique registry-style ids first. On the pack's own fixtures (about 6,500 findings across eight languages) this
  matches the default engine exactly, apart from taint findings added by `--taint-intrafile` and one finding
  that a `# nosemgrep: <registry id>` comment now correctly suppresses. A scan that touches zero files is an error, not a clean result.
- **Stitching limits.** One call edge; name-based; callee evidence comes from the first scan's own findings, so a
  CWE the pack has no pattern rule for gets no stitching. Some pack rules take a function's own parameters as their sources
  (`detect-child-process`, `node-mysql-sqli`); a function is a callee for those when the source is on the line it opens on.
  The bridge sink patterns were checked to validate and match in 13 languages on small samples (Python, JS/TS, Java,
  Kotlin, Scala, Go, Ruby, PHP, C#, Rust, Swift, C); end to end it is exercised on Python and, with the pack's real
  rules, on JavaScript (`js-express`: a real join and a join into a validating helper).
- **Lightly tested, not tuned.** The defaults were checked against the starter benchmark (above), which cannot rank
  settings that are both near its ceiling, and against nothing independent. Treat verdicts as ranked, explained leads.
- **The code is sent to Anthropic.** Use `--dry-run` to read the prompts first. The cache and `triage/` hold model output that quotes code.
- **The rules are not yours to resell.** `opengrep-rules` is LGPL-2.1 with a Commons Clause condition and says it is for
  "research, testing & benchmarking". It is fetched on demand and never bundled; read its LICENSE before commercial use.

## Development

How the code is laid out, and what to keep true when changing it, is in [docs/architecture.md](docs/architecture.md).

```bash
uv run pytest                                  # 369 tests: 13 run real opengrep (skipped without it), 1 needs the rule pack, 2 live tests are opt-in
uv run smartgrep rules sync && uv run pytest   # with the pack fetched, the test that checks the starter benchmark's labels against it runs too
SMARTGREP_LIVE=1 uv run pytest tests/test_live.py   # real API calls, cents
uv run python scripts/regenerate_fixtures.py   # re-record the saved opengrep scans the offline tests use
```

`tests/fixtures/*/` are deliberately vulnerable and carry ground truth in `expected.json` (by function
name, never in the sources, where it would leak into prompts). The benchmark's labels live in `benchmarks/`,
and `tests/test_starter_benchmark.py` fails if a label stops pointing at real code or the analyzer reports a site no label covers,
which is what editing a fixture or bumping `RULES_COMMIT` would do. The pack test reads the checkout in `$SMARTGREP_STATE_DIR` (default `./.smartgrep`).
