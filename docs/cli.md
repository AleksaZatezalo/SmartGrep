# Command-line reference

```
smartgrep scan TARGET [options]        scan a path and triage the findings
smartgrep eval [BENCHMARK] [options]   score the analyzer, with and without triage, on labelled cases
smartgrep rules sync [--state-dir DIR] fetch the pinned opengrep-rules
smartgrep --version
```

`python -m smartgrep ...` is the same command. The examples use `uv run smartgrep`, which is what the
README uses; after `uv sync` you can activate `.venv` and call `smartgrep` directly.

`smartgrep <command> --help` always prints the options of the version you have installed. This page adds
what `--help` has no room for: what each option does to the run, how the defaults are chosen, and how
the commands fail.

- [Prerequisites](#prerequisites)
- [`smartgrep scan`](#smartgrep-scan)
- [`smartgrep eval`](#smartgrep-eval)
- [`smartgrep rules sync`](#smartgrep-rules-sync)
- [Environment variables](#environment-variables)
- [Exit codes](#exit-codes)
- [The state directory](#the-state-directory)

## Prerequisites

| Needed for | What |
|---|---|
| Everything | Python 3.10 or newer, and the dependencies from `uv sync` |
| Any scan | [opengrep](https://github.com/opengrep/opengrep) on `PATH`, or its location given with `--opengrep-bin`. Without it the command stops with `opengrep was not found on PATH` |
| The first scan with the default rules | `git` and network access, once: the rule pack is fetched at a pinned commit into the state directory. Custom `--rules-dir` rules need neither |
| Triage (everything except `--dry-run`) | An Anthropic API key in `ANTHROPIC_API_KEY` (or `ANTHROPIC_AUTH_TOKEN`) |

## `smartgrep scan`

```
smartgrep scan TARGET [options]
```

Runs opengrep on `TARGET` (a directory or a single file), joins taint paths that cross files, groups the
findings into *sites* (a taint path, or a location flagged without one), asks the model for a verdict on
each, and writes the reports. The progress output numbers five stages: rules, scan, stitching, grouping
into sites with their prompts, and triage. See [architecture.md](architecture.md) for what each does.

`--dry-run` is the way to start: it does everything except call the model, prints an estimate of the
input tokens a real run would send, and needs no API key. The prompts it built are in `triage/` in the
output directory, so you can read exactly what would be sent.

### General

| Option | Default | Meaning |
|---|---|---|
| `TARGET` | required | Directory or file to scan |
| `--out DIR` | `smartgrep-out/<name>-<timestamp>` | Where the reports go. `<name>` is the target's name and the timestamp is `YYYYmmdd-HHMMSS`. See [output-formats.md](output-formats.md) |
| `--state-dir DIR` | `$SMARTGREP_STATE_DIR`, else `./.smartgrep` | The rule checkout and the LLM response cache. See [the state directory](#the-state-directory) |
| `-q`, `--quiet` | off | Print only the final summary, not the per-stage progress |

### Rules and scanning

| Option | Default | Meaning |
|---|---|---|
| `--rules-dir DIR` | the pinned `opengrep-rules` | Use your own rule directories (or rule files) instead of the pack. Repeatable. Edited rules are noticed and re-staged |
| `--lang RULESET` | detected from the target | Force these `opengrep-rules` directories instead of detecting them from the file extensions found. Repeatable. Choices: `ai apex bash c clojure csharp dockerfile elixir generic go html java javascript json kotlin ocaml php python ruby rust scala solidity swift terraform typescript yaml`. `generic` and `ai` are always included when detecting |
| `--category CAT` | `security` | Keep findings whose rule category is `CAT`. Repeatable; `all` keeps everything. A rule with no category is never dropped |
| `--min-severity LEVEL` | none | Drop findings below `INFO`, `WARNING` or `ERROR` |
| `--cwe CWE` | none | Keep only findings for this weakness. Repeatable. Accepts `78`, `cwe-78` or `CWE-78`. A finding that has no CWE is dropped when this is given |
| `--exclude PATTERN` | none | Passed to opengrep's `--exclude`. Repeatable. Directories named `smartgrep-out` and `.smartgrep` are always excluded, so a scan does not read its own output or cache |
| `--no-intrafile` | off | Turn off opengrep's intra-file inter-procedural taint analysis (`--taint-intrafile`) |
| `--no-stitch` | off | Do not look for taint paths that cross files. Saves the second opengrep run |
| `--opengrep-bin PATH` | `opengrep` from `PATH` | The opengrep executable |
| `--opengrep-json FILE` | none | Triage a saved opengrep JSON file instead of scanning. `TARGET` must still be the code the scan was made on, because the prompts quote it. Stitching is skipped unless `--opengrep-bridge-json` is also given |
| `--opengrep-bridge-json FILE` | none | With `--opengrep-json`: a saved `opengrep-bridge.json` to stitch from |

### Triage

| Option | Default | Meaning |
|---|---|---|
| `--model NAME` | `$SMARTGREP_MODEL`, else `claude-sonnet-5-5` | The model that judges each site |
| `--effort LEVEL` | `$SMARTGREP_EFFORT`, else `medium` | How much the model thinks: `low`, `medium`, `high`, `xhigh` or `max` |
| `--max-tokens N` | `8192` | Output limit per call. Thinking tokens count toward it, and a reply cut off at the limit is an error for that site |
| `--context-lines N` | `5` | Lines of code shown above and below each step of a path |
| `--whole-function-lines N` | `40` | Show a whole function when it has at most this many lines, so a guard far above a step stays visible. `0` turns it off |
| `--concurrency N` | `4` | Model requests in flight at once. Use `1` for a repeatable run: which sites are dismissed by propagation depends on the order answers arrive in |
| `--max-sites N` | none | Triage at most `N` sites, highest priority first: by severity, then paths before pattern-only sites, then non-stitched before stitched, then rule confidence. The rest are reported as not triaged |
| `--no-prefilter` | off | Also send findings in test, vendored and minified files, which are otherwise skipped (and reported as such) |
| `--refresh` | off | Ignore cached model answers. New answers are still stored |
| `--dry-run` | off | Scan and build the prompts, but call no model |

Responses are cached on disk by model, effort, prompt version and the full prompt text, so repeating a run
is free. Changing `--model`, `--effort`, `--context-lines` or `--whole-function-lines` changes the key.

### Examples

```bash
# See what would be sent, and roughly how many tokens, without calling anything
uv run smartgrep scan path/to/repo --dry-run

# Full run, but cap the spend: only the 20 highest-priority sites
uv run smartgrep scan path/to/repo --max-sites 20

# Only command injection, only the serious rules
uv run smartgrep scan path/to/repo --cwe CWE-78 --min-severity ERROR

# Your own rules, no rule pack, no network
uv run smartgrep scan path/to/repo --rules-dir my-rules/

# A cheaper model, and look at a long function in full
uv run smartgrep scan path/to/repo --model claude-haiku-5-5 --whole-function-lines 80

# Re-triage an earlier scan without running opengrep again
uv run smartgrep scan path/to/repo --opengrep-json smartgrep-out/repo-.../opengrep.json \
    --opengrep-bridge-json smartgrep-out/repo-.../opengrep-bridge.json
```

## `smartgrep eval`

```
smartgrep eval [BENCHMARK] [options]
smartgrep eval --show RESULTS
```

Runs labelled cases through the same pipeline as `scan` and scores opengrep alone against opengrep plus
triage, with IRIS's metrics. How cases and labels are written is in
[../benchmarks/README.md](../benchmarks/README.md); how to use the harness to choose settings is in the
README under "Evaluating and tuning".

`BENCHMARK` is a `benchmark.json`, a directory containing one, or a single `case.json`. Exactly one of
`BENCHMARK` and `--show` must be given.

Repeat `--model`, `--effort`, `--context-lines` and `--whole-function-lines` to sweep them: **every
combination is run**, so two models and two context sizes are four configurations. Before it makes any
call it works out how many *new* calls the sweep needs (answers already cached are free) and refuses to
start above `--max-calls`.

### General

| Option | Default | Meaning |
|---|---|---|
| `BENCHMARK` | | What to run |
| `--show RESULTS` | | Re-render `report.md` from a saved `results.json` and print the tables. Scans nothing and calls no model, so a fixed metric or report can be re-rendered for free |
| `--case ID` | all cases | Run only this case. Repeatable |
| `--out DIR` | `smartgrep-out/eval-<benchmark>-<timestamp>` | Where `results.json` and `report.md` go. With `--show`: where `report.md` goes, default beside `RESULTS` |
| `--state-dir DIR` | `$SMARTGREP_STATE_DIR`, else `./.smartgrep` | The rule checkout, the scan cache and the response cache |
| `-q`, `--quiet` | off | Print only the final tables |

### Sweep (repeatable: every combination runs)

| Option | Default | Meaning |
|---|---|---|
| `--model NAME` | `$SMARTGREP_MODEL`, else `claude-sonnet-5-5` | |
| `--effort LEVEL` | `$SMARTGREP_EFFORT`, else `medium` | `low`, `medium`, `high`, `xhigh`, `max` |
| `--context-lines N` | `5` | Lines of code around each step |
| `--whole-function-lines N` | `40` | Show a whole function up to this long |
| `--stitch on\|off\|both` | `on` | Look for paths that cross files. `both` runs every configuration with and without |
| `--repeats N` | `1` | Run each configuration this many times, sampling the model afresh each time (each repeat uses its own cache namespace), to measure the model's noise |

### Running

| Option | Default | Meaning |
|---|---|---|
| `--dry-run` | off | Scan and score the analyzer alone; call no model and need no key |
| `--max-calls N` | `200` | Refuse to start a sweep that needs more new model calls than this |
| `--max-tokens N` | `8192` | Output limit per call, thinking included |
| `--concurrency N` | `4` | Model requests in flight at once |
| `--refresh` | off | Ignore cached model answers (new ones are still stored) |
| `--rescan` | off | Ignore cached opengrep scans. Scans are otherwise cached per case and reused until the code, the labels, the rules, the scan settings or opengrep change |
| `--rules-dir DIR` | each case's own rules, else the pack | Use these rules for every case. Repeatable |
| `--category CAT` | `security` | Keep findings whose rule category matches |
| `--min-severity LEVEL` | none | Drop findings below this severity |
| `--no-prefilter` | off | Also judge findings in test, vendored and minified files |
| `--no-intrafile` | off | Turn off opengrep's intra-file inter-procedural taint analysis |
| `--opengrep-bin PATH` | `opengrep` from `PATH` | The opengrep executable |

### Examples

```bash
uv run smartgrep eval benchmarks/starter --dry-run          # the analyzer alone: no key, no cost
uv run smartgrep eval benchmarks/starter                    # and with triage at the defaults
uv run smartgrep eval benchmarks/starter \
    --model claude-sonnet-5-5 --model claude-haiku-5-5 \
    --context-lines 5 --context-lines 25                    # four configurations
uv run smartgrep eval benchmarks/starter --repeats 3        # measure the model's noise
uv run smartgrep eval --show smartgrep-out/eval-.../results.json
```

## `smartgrep rules sync`

```
smartgrep rules sync [--state-dir DIR]
```

Fetches `opengrep-rules` at the commit this version of SmartGrep is pinned to, into
`<state>/rules/opengrep-rules`, and prints the commit. Scans do this on demand, so you only need the
command to fetch ahead of time (for an offline machine, or before running the tests that need the pack).
It is safe to repeat: when the checkout is already at the pinned commit nothing is downloaded, and it
refuses to overwrite a non-empty directory that is not a git checkout.

The rules are never copied into this repository. `opengrep-rules` is LGPL-2.1 with a Commons Clause
condition and is meant for research, testing and benchmarking; read the `LICENSE` in the checkout before
using it commercially.

## Environment variables

| Variable | Read by | Meaning |
|---|---|---|
| `ANTHROPIC_API_KEY` | `scan`, `eval` | API credentials. Not needed with `--dry-run` |
| `ANTHROPIC_AUTH_TOKEN` | `scan`, `eval` | A bearer token, accepted instead of the key |
| `SMARTGREP_STATE_DIR` | all commands | Default for `--state-dir`. Falls back to `.smartgrep` in the current directory |
| `SMARTGREP_MODEL` | `scan`, `eval` | Default for `--model` |
| `SMARTGREP_EFFORT` | `scan`, `eval` | Default for `--effort` |
| `SMARTGREP_LIVE` | the test suite | Set to `1` (with an API key) to run the tests that call the real API |

The Anthropic SDK reads its own variables too, for example `ANTHROPIC_BASE_URL`; SmartGrep does not change
how it does. The command-line option always wins over the variable.

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Success |
| `1` | The run finished, but some site could not be judged because its request failed. `scan` also returns `1` when triage aborted on a fatal API error such as a rejected key or an unknown model. The reports are written, and the sites that were not judged are listed in them. (For `eval`, a site that could not be judged counts as not dismissed) |
| `2` | A problem you can fix: a missing target, a missing API key, a rules directory or benchmark that does not exist or is malformed, opengrep missing or producing no output, a scan that touched no files. For `eval`, a fatal API error also ends here. The message goes to stderr without a traceback. Invalid command-line arguments also exit with `2` |
| `130` | Interrupted with Ctrl-C |

A scan that touches zero files although the target has source files is deliberately an error (`2`) and not
an empty, clean-looking report.

## The state directory

Everything SmartGrep keeps between runs lives under one directory, `./.smartgrep` unless you say
otherwise. Keep it out of version control:

```
<state>/
  rules/opengrep-rules/          the pinned rule pack: a shallow git checkout
  rules-staged/<key>/<slug>/     copies of the chosen rules with unique ids, which is what opengrep is given
  cache/llm/<xx>/<sha256>.json   one stored model answer per distinct request
  eval-cache/<case>-<digest>/    scans cached by `eval` (scan.json, bridge.json, meta.json)
```

It is safe to delete any of it; it is rebuilt or refetched as needed. Deleting `cache/llm` throws away
paid-for answers. The cache and the `triage/` output hold model output that quotes your code, so treat the
state directory like the code itself.
