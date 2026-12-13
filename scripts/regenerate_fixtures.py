"""Regenerate the saved opengrep outputs under tests/fixtures from the real tool.

The offline tests parse these files instead of running opengrep. Run this after changing the
scanner flags, the staging of rule ids, or the bridge-rule generation, then review the diff:

    uv run python scripts/regenerate_fixtures.py

It needs opengrep on PATH. Machine-specific path prefixes are stripped so the files are stable.
"""

from __future__ import annotations

import json
import re
import tempfile
from pathlib import Path

from smartgrep.rules import stage_rules
from smartgrep.scanner import find_opengrep, parse_results, run_opengrep
from smartgrep.stitch import stitch

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "tests" / "fixtures"


def keep_what_the_parser_reads(raw: dict) -> dict:
    """Trim opengrep's JSON to what `smartgrep.scanner` reads, so the saved files stay small.

    That is the version, the results, the errors and the list of scanned files (``skipped`` is
    emptied). Rule ids lose any machine-specific prefix in front of them.
    """
    out = {
        "version": raw.get("version"),
        "results": raw["results"],
        "errors": raw["errors"],
        "paths": {"scanned": raw["paths"]["scanned"], "skipped": []},
    }
    # Machine-specific dotted prefixes can appear in ids if a default-engine scan is ever used.
    for r in out["results"]:
        r["check_id"] = re.sub(r"^.*?(smartgrep-bridge\.|fixture-)", r"\1", r["check_id"])
    return out


def main() -> None:
    """Scan the two fixtures with the real opengrep, run the stitcher's bridge scan on the second,
    and save the three outputs under tests/fixtures/."""
    binary = find_opengrep()
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)

        # pycmdi: single-file taint flows, from one hand-written rule. Staging gives its rule the
        # same registry-style id a real scan would use.
        pycmdi = FIXTURES / "pycmdi"
        staged = stage_rules([pycmdi / "rule.yaml"], tmp_path / "staged", key="fx-pycmdi")
        raw = run_opengrep(pycmdi, staged, binary=binary)
        (FIXTURES / "opengrep_pycmdi.json").write_text(json.dumps(keep_what_the_parser_reads(raw), indent=1))

        # stitch: the first scan, and then the bridge scan that `stitch` derives from it.
        stitch_dir = FIXTURES / "stitch"
        staged = stage_rules([stitch_dir / "rule.yaml"], tmp_path / "staged", key="fx-stitch")
        raw = run_opengrep(stitch_dir, staged, binary=binary)
        (FIXTURES / "opengrep_stitch.json").write_text(json.dumps(keep_what_the_parser_reads(raw), indent=1))

        result = stitch(
            parse_results(raw), target=stitch_dir, rule_dirs=[stitch_dir / "rule.yaml"],
            out_dir=tmp_path, binary=binary, log=print,
        )
        assert result.raw is not None, "stitching produced no bridge scan; check the fixture rule"
        (FIXTURES / "opengrep_stitch_bridge.json").write_text(json.dumps(keep_what_the_parser_reads(result.raw), indent=1))
        print("stitch info:", result.info)

    for name in ("opengrep_pycmdi.json", "opengrep_stitch.json", "opengrep_stitch_bridge.json"):
        data = json.loads((FIXTURES / name).read_text())
        print(f"{name:<34} {len(data['results'])} results")


if __name__ == "__main__":
    main()
