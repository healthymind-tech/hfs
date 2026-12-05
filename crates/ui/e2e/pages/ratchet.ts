import { test } from "@playwright/test";

// The design ratchet (DESIGN.md § Enforcement, scripts/ui-lint/pw_ratchet.py).
//
// A cross-page guard records each offender it finds as one finding string
// before it asserts. The test still fails as before; the CI ratchet then
// compares the findings of every failed test against the committed baseline
// (crates/ui/e2e/ratchet-baseline.json) and fails the job only on findings
// that are not in it. Findings must therefore be stable strings: route +
// rule + selector, never timings or pixel sizes that wobble between runs.
export function recordFindings(findings: readonly string[]): void {
  if (!findings.length) return;
  test.info().attachments.push({
    name: "ds-findings",
    contentType: "application/json",
    body: Buffer.from(JSON.stringify([...new Set(findings)].sort())),
  });
}
