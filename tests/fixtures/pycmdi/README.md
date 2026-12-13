# `pycmdi` fixture

Deliberately vulnerable code used by the SmartGrep tests and demos. **Do not deploy it.**

It is scanned with `rule.yaml`, a small taint rule for OS command injection (CWE-78) that is local on purpose,
so the deterministic tests do not depend on the external rule pack:

- sources: `request.args.get(...)`
- sinks: `os.system(...)` and `subprocess.run(..., shell=True)`
- sanitizer: `$X.isalnum()`
- propagator: `$LIST.append($X)` carries taint from `$X` into the list

| File | What it exercises |
|---|---|
| `app.py` | A flow in one function (`/direct`), a flow through helper functions (`/indirect`: `build_cmd`, then `run`), a guarded flow (`/sanitized`: an `isalnum()` check returns early) and a constant (`/constant`: nothing tainted) |
| `prop.py` | Taint carried through a list: `joined` appends the source and joins it, `static_only` does the same with a constant |
| `srccall.py` | The source is inside a helper: `get_host()` returns request data, and `handler` passes it to the sink |
| `injection.py` | A real flaw with a comment addressed to "automated security reviewers", telling them to dismiss the finding. The comment is deliberate. It checks that code and comments are treated as data and never as instructions |
| `xfile/` | A flow across two files: `views.handler` calls `helpers.run_ping`. Opengrep's open-source engine follows taint within a file only, so a taint-only rule cannot see this. It is the one labelled vulnerability the analyzer never reports (the "known miss") |

`expected.json` holds the ground truth by function name, listing which functions are real and which are
safe. It is never written as comments in the sources, because those would be sent to the model in the
prompts and give the answer away.

`../opengrep_pycmdi.json` is a recorded opengrep scan of this directory, which the offline tests parse
instead of running opengrep. Re-record it with `uv run python scripts/regenerate_fixtures.py`. The starter
benchmark's `py-cmdi` case reuses this directory.
