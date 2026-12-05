#!/usr/bin/env python3
"""Ratchet for the Playwright design guards (DESIGN.md § Enforcement).

Reads a Playwright JSON report (PLAYWRIGHT_JSON_OUTPUT_NAME, reporter "json")
of the gated specs and compares it with crates/ui/e2e/ratchet-baseline.json:

  * a failed test that attached `ds-findings` (pages/ratchet.ts) is known when
    every one of its findings is in the baseline's `findings` list;
  * a failed test without findings is known when its id is in `tests`;
  * anything else is NEW and fails the job.

Baseline entries that no longer fail are reported as fixed (with a reminder to
run --update) but do not fail the job, so the gate can be required today and
only ever tightens.

Usage
  python3 scripts/ui-lint/pw_ratchet.py results.json            # check
  python3 scripts/ui-lint/pw_ratchet.py results.json --update   # rewrite the baseline
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BASELINE = ROOT / "crates/ui/e2e/ratchet-baseline.json"


UUID_RE = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")


def normalize(finding: str) -> str:
    """Strip run-specific parts (ids of seeded fixtures) so findings compare across runs."""
    return UUID_RE.sub("{id}", finding)


def walk(suite, path, out):
    for s in suite.get("suites", []) or []:
        walk(s, path + [s.get("title", "")], out)
    for spec in suite.get("specs", []) or []:
        for t in spec.get("tests", []) or []:
            out.append((path + [spec.get("title", "")], spec.get("file", ""), t))


def collect(report: dict):
    """Yield (test_id, status, findings|None) for every test in the report."""
    entries = []
    for s in report.get("suites", []):
        walk(s, [], entries)
    for path, file, t in entries:
        project = t.get("projectName", "")
        title = " › ".join(p for p in path if p and not p.endswith(".ts"))
        tid = f"{project} :: {Path(file).name} :: {title}"
        status = t.get("status", "")  # expected | unexpected | flaky | skipped
        findings = None
        results = t.get("results", []) or []
        if results:
            last = results[-1]
            for a in last.get("attachments", []) or []:
                if a.get("name") == "ds-findings" and a.get("body"):
                    try:
                        findings = sorted({normalize(f) for f in json.loads(base64.b64decode(a["body"]).decode("utf-8"))})
                    except (ValueError, UnicodeDecodeError):
                        findings = None
        yield tid, status, findings


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("report")
    ap.add_argument("--update", action="store_true")
    args = ap.parse_args()

    report = json.loads(Path(args.report).read_text(encoding="utf-8"))
    failed_tests, failed_findings, passed = set(), set(), set()
    per_test = {}
    for tid, status, findings in collect(report):
        if status == "unexpected":
            if findings:
                per_test[tid] = findings
                failed_findings.update(findings)
            else:
                failed_tests.add(tid)
        elif status in ("expected", "flaky"):
            passed.add(tid)

    if args.update:
        data = {
            "_comment": "Known failures of the gated Playwright design guards (scripts/ui-lint/pw_ratchet.py). "
            "CI fails on anything not listed. Shrink it as pages are fixed; never grow it without review.",
            "tests": sorted(failed_tests),
            "findings": sorted(failed_findings),
        }
        BASELINE.write_text(json.dumps(data, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"baseline written: {len(failed_tests)} tests, {len(failed_findings)} findings")
        return 0

    base = json.loads(BASELINE.read_text(encoding="utf-8")) if BASELINE.exists() else {}
    base_tests = set(base.get("tests", []))
    base_findings = {normalize(f) for f in base.get("findings", [])}
    gha = os.environ.get("GITHUB_ACTIONS") == "true"

    new_tests = sorted(failed_tests - base_tests)
    new_findings = {tid: sorted(set(f) - base_findings) for tid, f in per_test.items()}
    new_findings = {k: v for k, v in new_findings.items() if v}
    fixed_tests = sorted(base_tests & passed) + sorted(base_tests - failed_tests - passed - set(per_test))
    fixed_findings = sorted(base_findings - failed_findings)

    for tid in new_tests:
        msg = f"NEW failure (not in ratchet-baseline.json): {tid}"
        print(f"::error title=design ratchet::{msg}" if gha else msg)
    for tid, items in new_findings.items():
        for f in items:
            msg = f"NEW finding in {tid}: {f}"
            print(f"::error title=design ratchet::{msg}" if gha else msg)
    if fixed_tests or fixed_findings:
        msg = (f"{len(fixed_tests)} baselined test(s) and {len(fixed_findings)} finding(s) no longer fail — "
               "remove them: python3 scripts/ui-lint/pw_ratchet.py <report.json> --update (and commit).")
        print(f"::notice title=design ratchet::{msg}" if gha else f"note: {msg}")
        for t in fixed_tests[:50]:
            print(f"  fixed test: {t}")
        for f in fixed_findings[:50]:
            print(f"  fixed finding: {f}")

    print(f"design ratchet: {len(failed_tests)} failed tests without findings, "
          f"{len(failed_findings)} findings in failed tests; baseline {len(base_tests)} tests / {len(base_findings)} findings")
    if new_tests or new_findings:
        print("design ratchet: FAILED — new design-guard failures (see above).")
        return 1
    print("design ratchet: OK (no new failures)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
