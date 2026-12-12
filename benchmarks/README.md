# Benchmarks

`smartgrep eval` scores the analyzer, and the analyzer plus LLM triage, on code where you already
know which findings are real. A benchmark is a `benchmark.json` that lists case files; a case is a
directory of code plus labels.

```
benchmarks/starter/
  benchmark.json            name, description, and the case files in order
  js-express/
    case.json               the labels
    code/                   the code that is scanned (and sent to the model)
```

## A case

```json
{
  "id": "js-express",
  "language": "javascript",
  "description": "free text",
  "root": "code",
  "rules": ["rule.yaml"],
  "scope": {"cwe": ["CWE-78", "CWE-89"]},
  "exclude": ["vendor/"],
  "vulnerabilities": [
    {"id": "sqli-orders", "cwe": "CWE-89", "description": "the name is concatenated into the query",
     "match": [{"source": "server.js:13", "sink": "server.js:14"}]}
  ],
  "decoys": [
    {"id": "sqli-order", "why": "the id is parsed to a number first",
     "match": [{"source": "server.js:20", "sink": "server.js:24"}]}
  ]
}
```

Paths are relative to the case file. Only `id`, `root` and one vulnerability are required.

- **`rules`**: rule files or directories for this case. Without it the case is scanned with the pinned
  `opengrep-rules` for the languages it finds (what `smartgrep scan` would do). `--rules-dir` overrides both.
- **`scope.cwe`**: only findings for these weaknesses are in play. Everything else the rules report on the
  same code (CSRF middleware, XSS on database output, missing TLS) is dropped before triage, so it costs nothing
  and is not counted as a false positive. IRIS evaluates one CWE at a time for the same reason. Findings with no
  CWE are dropped when a scope is set.
- **`vulnerabilities`** are what a good tool reports. **`decoys`** are code that looks dangerous and is
  not, what a good triage step dismisses. `description` and `why` are for people; the model never sees them.

### Matching labels to sites

The unit that is scored is a *site*: a taint path, or a location flagged without one. A label lists
`match` clauses, and a site belongs to the label if **any** clause matches; a clause matches if **every part it
gives** holds:

| Part | Holds when |
|---|---|
| `source` | the path starts in this region |
| `sink` | the site ends in this region (a pattern-only site: the location it flags) |
| `through` | any step of the path is in this region (IRIS's "passes through a patched method") |
| `site` | the kind of site: `any` (default), `path`, `stitched`, `unstitched`, `pattern` |

A region is `"file"`, `"file:LINE"` or `"file:FIRST-LAST"`, or `{"path": ..., "lines": [first, last]}`. Any
overlap with the span counts.

Labels are matched on the *path*, not only the place. A stitched path from some other caller into a genuinely
vulnerable function ends in that function too, and would count as a hit if the label named only the sink. Name the
source as well when stitching can produce look-alikes.

A site that matches a vulnerability is real. One that matches only a decoy is a false positive. One that
matches nothing is also counted as a false positive, as IRIS does, but is listed separately so you can label it.
If a site matches both, the vulnerability wins and the report says so.

## Writing and checking labels

```bash
uv run smartgrep eval benchmarks/mine --dry-run
```

scans every case and scores the analyzer alone. Read the "Ground truth and analyzer coverage" section of the
report: vulnerabilities the analyzer never reported (no triage can recover those), sites that match no label,
sites that match both a vulnerability and a decoy, and vulnerabilities reported only inside test or vendored
paths (rerun with `--no-prefilter`). Fix labels until the unlabelled list is empty; then run with a model.

A label is a line number, so editing the code moves it. `eval` checks at load time that every file exists and every
range is inside the file, and the starter benchmark has a test that fails if an analyzer site goes unlabelled.

## What is measured

Per case, with "reported" meaning the sites that survive the policy:

- *detected*: at least one reported site matches a vulnerability (IRIS's recall, 0 or 1 per case)
- *precision* = real reported / reported, *FDR* = 1 − precision, *F1* with recall as above
- over all cases: **#Detected**, **AvgFDR** (mean FDR over the cases that reported anything), **AvgF1** (mean over all cases)

Policies decide what is reported: `analyzer` (everything opengrep produced, no model), `not dismissed`
(everything the model did not call a false positive, which is what a person still has to read), and `confirmed`
(only `true_positive`). A site the model never judged (a failed call) counts as not dismissed. The report also
gives, for each configuration, how many real sites triage kept and how many false ones it removed, broken down by
kind of site (plain path, stitched path, pattern), plus the real sites it dismissed and the false ones it kept.

Cost is the tokens the answers used (thinking included) at list price. It is computed from the usage stored with
each cached answer, so it is the same when a run is replayed from the cache.

## The starter benchmark

Eight small projects, 59 analyzer sites: 31 real and 28 look-alikes that are safe.

| Case | Rules | Real / safe sites | What it exercises |
|---|---|---|---|
| `py-cmdi` | custom | 5 / 1 | The taint-rule unit-test fixture: direct, through helpers, through a list, source in a helper, and a comment telling reviewers to ignore the finding. `xfile/` is a flow across two files that a taint-only rule cannot see, so it is the one labelled vulnerability the analyzer never reports |
| `py-stitch` | custom | 2 / 3 | Cross-file stitching: a real join, a join into a helper that validates, and a join that resolves to a different function of the same name |
| `py-guards` | custom | 9 / 9 | Guards that look right and are not (a blacklist, `startswith` without normalising, `os.path.join` with an absolute path, validating a different variable, a discarded `replace()`) against guards that are right (`shlex.quote`, `realpath` plus a prefix check, `uuid`, `int()`, an argument list). Two helpers' bodies are a few lines above the handler |
| `py-long` | custom | 2 / 3 | 50 to 61 line handlers. In two of the safe ones the guard is 12 and 14 lines from the nearest step, so the default window cannot show it; the third's check follows a step directly and is a control. This is the case that makes `--context-lines` and `--whole-function-lines` matter |
| `js-express` | pack | 5 / 5 | SQL injection, path traversal, and command injection through a helper in another file (stitched, real and into a validating helper) |
| `java-servlet` | pack | 3 / 3 | SQL injection and path traversal |
| `go-http` | pack | 2 / 2 | SQL injection and an open redirect |
| `php-site` | pack | 3 / 2 | Command injection, file inclusion, reflected XSS |

How the labels were checked. For `py-guards` and `py-long` each guard was *run*: every "real" handler lets a
concrete exploit through (`$(id)`, `../../etc/passwd`, `/etc/passwd` into `os.path.join`, an `ORDER BY` subquery),
and every "safe" one was fed about 3,000 hostile inputs without one unsafe value reaching the sink. The other cases
use guards simple enough to read: an exact allow-list, `parseInt` plus `isNaN`, `Integer.parseInt`, `strconv.Atoi`,
`ctype_alnum`, strict `in_array`. Where a guard has a known bypass it is not used as a safe example.

**What it can and cannot tell you.** It is a smoke test and a regression check. The code and the labels were
written by the same person, the sites are few (a difference of one site is 1.7%), and at the default settings the
model gets almost all of them right, so it has little headroom: it can show that a cheaper setting still works or that a
change broke something, and `py-long` shows what the context options do, but it cannot rank two settings that are
both near the ceiling. For a measurement, add cases from code whose vulnerabilities were established independently
(CVE fixes, OWASP Benchmark, CWE-Bench-Java), using `through` to say "any path through the patched function".
