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

## Finding: `$bulk-submit` does not validate under enforce

Checked 2026-12 on hm/main 33c5944ed. **Bulk imports bypass write-path
validation in every mode, including `enforce`.** The submit worker
(`DefaultSubmitWorker`, `helios-persistence`) parses each NDJSON line and checks
its declared resource type, then stores it; it has no access to the REST layer's
`ValidationService`. A Patient that `PUT /Patient/x` refuses with `422` under
`enforce` is stored by `$bulk-submit` and counted as a success; a later update of
it through REST is then refused. The console's Import page uses the same path.

Pinned by `crates/rest/tests/bulk_submit_validation_enforce.rs` (it asserts the
current behaviour and is expected to be flipped by the fix, tracked separately on
hm/bulk-submit-validate). Until then: run a validation scan after every bulk
import into an endpoint that is, or will be, in `enforce`.
