# Validation scans

Write-path validation (`HFS_VALIDATION_MODE`, or an endpoint's own
`validation.mode`) only checks a resource when it is written. Resources stored
while validation was `off` or `log` are never checked again. Once an endpoint
is in `enforce`, **any** update of such a resource fails with `422` until the
resource is corrected, even when the client only touched an unrelated field.

A validation scan answers the operator's question before switching: *how many
stored resources would enforce refuse to update, why, and which are they?*

## What a scan does

* Validates every **current** (non-deleted) resource of one endpoint, or of the
  chosen resource types, last updated before the scan started (the snapshot
  bound: a resource written during the scan is never counted twice; writes after
  the start went through the write path's own validation).
* Uses **exactly** what an `enforce` write to that endpoint uses, whatever the
  endpoint's current mode: the endpoint's terminology provider, its
  stored-profile switch, its `requiredProfiles` for the type, `meta.profile`
  claims, IG global profiles (`ValidationService::validate_as_enforce`). An
  endpoint without a `validation` section uses the server's `HFS_VALIDATION_*`.
  A resource with at least one `error` issue is **invalid**; warnings only are
  counted separately and do not block enforce.
* Records durably: totals per resource type, counts per
  `(severity, issue code, path)` (array indices removed, at most 500 keys), and a
  list of failing resources (type, id, versionId, error/warning counts, error
  codes, the first N issues; at most `maxFailures` resources — the counts are
  always complete).

* Skips by default, and counts separately (`counters.skippedPackage`,
  `counters.skippedAuditEvents`, the summary's `skipped`, the console's
  "N package resources skipped" line):
  * **package-installed resources** (`excludePackageResources`, default
    `true`): every resource the IG package manager wrote into the endpoint's
    tenant (`hfs_package_resources`, target `hfs`, not `preexisting`). IG
    conformance resources and examples are not the endpoint's data, and their
    own defects (version skew between IG and core value sets, R5 content in
    R4 packages, example data) made the verdict meaningless. They stay in the
    plan and count toward progress; per type the console shows a *Skipped
    (package)* column.
  * **`AuditEvent`** (`excludeAuditEvents`, default `true`): written by the
    server, immutable, never updated by a client, so enforce cannot affect
    them. Left out of the plan. Naming `AuditEvent` in `resourceTypes` (or
    ticking it in the console) scans them anyway.

  Both are off-able per scan (`{"excludePackageResources": false,
  "excludeAuditEvents": false}`, or the console's *What to skip* boxes).

## Running a scan

Console: **endpoint → Data → Validation scan** (`/ui/e/{endpoint}/data/validation-scan`).
Pick types (empty = all), optionally lower the speed, start; the page shows a
progress bar, the verdict line (`Safe to enable enforce: 0 invalid of M` /
`N invalid of M`), totals by type and by issue, and the failing resources with
links to each resource. CSV and NDJSON downloads. The endpoint's
**Validation** settings page shows the last scan's result next to *Enforce*.

Admin API (viewer role to read, endpoint admin to start/pause/resume/cancel),
`docs/api/admin-endpoints.yaml`:

```
POST /admin/endpoints/{name}/validation-scans          {"resourceTypes": ["Patient"], "maxPerSecond": 100}
GET  /admin/endpoints/{name}/validation-scans[/{id}]
POST /admin/endpoints/{name}/validation-scans/{id}/$pause | $resume | $cancel
GET  /admin/endpoints/{name}/validation-scans/{id}/summary
GET  /admin/endpoints/{name}/validation-scans/{id}/failures?type=&code=&_offset=&_count=
GET  /admin/endpoints/{name}/validation-scans/{id}/export?format=csv|ndjson&type=&code=
```

One active (queued, running or paused) scan per endpoint.

## Execution, safety, multiple instances

A scan is a row of `hfs_validation_scans` plus, while it should run, a
`cluster_jobs` row of kind `validation-scan`. Any instance's worker claims it
(`FOR UPDATE SKIP LOCKED`), heartbeats its lease, reads a page (keyset cursor
`(last_updated, id)` of the bulk-export reader), validates it on the validation
thread pool with the configured concurrency, then writes **one checkpoint
transaction** (cursor, counters, the page's failing resources) fenced by its
lease token. Pause and cancel are requests the worker honours at the next page
boundary; a queued scan pauses or cancels at once. A crashed worker's lease
expires (`HFS_VALIDATION_SCAN_LEASE_SECS`) and another instance continues from
the last checkpoint; the dead worker's late writes are refused. On SQLite /
memory deployments the store and queue are in memory (single instance), like
sync runs.

| Variable | Default | |
|---|---|---|
| `HFS_VALIDATION_SCAN_ENABLED` | `true` | workers run on this instance |
| `HFS_VALIDATION_SCAN_WORKERS` | `1` | scans worked at once per instance |
| `HFS_VALIDATION_SCAN_CONCURRENCY` | `2` | resources validated at once (per scan, 1–16) |
| `HFS_VALIDATION_SCAN_MAX_PER_SECOND` | `200` | throttle (per scan, `0` = none) |
| `HFS_VALIDATION_SCAN_PAGE_SIZE` | `200` | resources per page / checkpoint |
| `HFS_VALIDATION_SCAN_ISSUES_PER_RESOURCE` | `10` | issues kept per failing resource |
| `HFS_VALIDATION_SCAN_MAX_FAILURES` | `10000` | failing resources kept per scan |
| `HFS_VALIDATION_SCAN_LEASE_SECS` | `60` | lease; heartbeat every sixth |
| `HFS_VALIDATION_SCAN_KEEP` | `20` | finished scans kept per endpoint |

Requires `HFS_MANAGER=on`. Storage: fork migration `hm-0050-validation-scans`
(additive).

## `$bulk-submit` and validation (fixed)

Found 2026-12 on hm/main 33c5944ed: bulk imports bypassed write-path validation
in every mode, including `enforce`. Fixed on hm/bulk-submit-validate: each
imported resource is now validated exactly like a direct write to the same
endpoint (mode, terminology, `storedProfiles`, `requiredProfiles`). Under
`enforce` an invalid resource is not stored and gets a per-resource line in the
import's error output; covered by `crates/rest/tests/bulk_submit_validation.rs`.
Data imported before the fix may still hold invalid resources: run a validation
scan on endpoints that received bulk imports before switching them to `enforce`.

## Performance (measured 2026-12-02)

Throw-away stack on the shared test server (release build, PostgreSQL 16, one
hfs instance, `HFS_VALIDATION_TERMINOLOGY=embedded`; the host carried other
people's builds, load average 25–30, so absolute numbers are noisy). Endpoint
`lab`: 50,000 resources (20,000 Patient, 30,000 vital-signs Observation), 5,800
seeded invalid — every scan counted exactly 5,800. Writer: 8 clients PUTting
valid Patients into the default endpoint (enforce), 45 s per phase
(`hfs-eval/eval/scripts/vscan/bench.py`).

| Phase | Scan rate | Writes/s | Write p50 / p95 / p99 (ms) |
|---|---|---|---|
| no scan | — | 72 | 100 / 202 / 331 |
| scan at the defaults (concurrency 2, 200/s) | 200/s | 82 | 84 / 197 / 306 |
| scan unthrottled, concurrency 4 | 1,003/s | 59 | 97 / 384 / 453 |

Full scans without writers: 50,000 resources in 250 s at the defaults
(200/s), 42 s unthrottled with concurrency 4 (1,196/s).

At the default throttle the scan's effect on write latency is within the
noise of this host. Unthrottled it costs writes about a fifth of their
throughput and doubles p95, because scan and write validation share the
validation thread pool — keep `maxPerSecond` on for a live endpoint and
lift it only in a quiet window. At 200/s, 1 M resources take about 1.4 h.
