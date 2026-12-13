# `stitch` fixture

Deliberately vulnerable code for the stitching tests and demos. **Do not deploy it.**

`rule.yaml` has two rules:

- `fixture-cmd-injection` is a taint rule: `request.args.get(...)` reaching `os.system(...)` or
  `subprocess.run(..., shell=True)`, with `isalnum()` as a sanitizer. It is the source of the bridge rules.
- `fixture-shell-true` is an audit-style pattern rule that flags `subprocess.run(<not a literal>, shell=True)`.
  It is the evidence that a function contains a sink, which is what makes that function a callee.

Opengrep follows taint within a file only, so none of the flows below is found by the taint rule alone. They
are recovered by stitching.

| File | Role |
|---|---|
| `helpers.py` | The callees. `run_ping` runs a shell command with its argument unguarded. `run_ping_safe` rejects anything that is not alphanumeric first |
| `views.py` | Callers. `handler_real` passes request data to `helpers.run_ping`. `handler_guarded` passes it to `helpers.run_ping_safe` |
| `other.py` | A different `run_ping`, with the same name and harmless: it only builds a label |
| `views_collision.py` | Calls `other.run_ping` with request data. Joined by name alone it looks like a path into `helpers.run_ping`, so it tests whether the model checks that the call really resolves to that function |
| `views_const.py` | Calls `helpers.run_ping("localhost")`. A constant, so no tainted value reaches the call and no path should be stitched |

`expected.json` holds the ground truth. It is never put in the sources, because it would leak into the
prompts. The three stitched paths and their truth:

| Caller | Callee | Truth |
|---|---|---|
| `views.py:handler_real` | `helpers.py:run_ping` | Real |
| `views.py:handler_guarded` | `helpers.py:run_ping_safe` | False: the callee rejects non-alphanumeric input before the sink |
| `views_collision.py:handler` | `helpers.py:run_ping` | False: the call resolves to `other.run_ping`, which is harmless |

`../opengrep_stitch.json` and `../opengrep_stitch_bridge.json` are recorded opengrep scans of this
directory (the first scan and the bridge scan), which the offline tests parse instead of running opengrep.
Re-record them with `uv run python scripts/regenerate_fixtures.py`. The starter benchmark's `py-stitch` case
reuses this directory.
