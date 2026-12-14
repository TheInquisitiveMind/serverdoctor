# Tool contracts (schema_version 1.0)

These names, inputs and fields are the public API of v0.1. Incompatible changes require a new schema
version. The exact JSON Schemas are served by `tools/list` (`inputSchema`, `outputSchema`).

## Common rules

- Every input is a JSON object; unknown fields, wrong types and out-of-range values are rejected with
  `INVALID_ARGUMENT` before anything is read. Optional fields marked `?` take the default shown.
- A successful call returns `structuredContent` (the envelope below) and the same JSON as a text block
  for clients that only read `content`.
- Dates are UTC RFC 3339, sizes are integer bytes, durations are milliseconds, percentages are 0 to 100
  (except process CPU, where 100 means one full core).
- Missing data is `null`, never `0`.
- A tool execution error is a result with `isError: true` and the text `CODE: message`.

```json
{
  "schema_version": "1.0",
  "host": "production-01",
  "collected_at": "2026-12-10T10:42:00Z",
  "duration_ms": 1042,
  "status": "ok",
  "data": {},
  "warnings": [],
  "truncated": false
}
```

| Field | Meaning |
| --- | --- |
| `host` | Alias from `server.name`, never the real hostname. |
| `status` | `ok`; `partial` when part of the data could not be read (see `warnings`); `unavailable` when the capability does not exist on this host (for example no systemd), with `data: null`. |
| `warnings` | `[{code, message}]`, short and safe. |
| `truncated` | `true` when whole records were dropped to respect limits. |

| Error code | When |
| --- | --- |
| `INVALID_ARGUMENT` | Malformed or out-of-range input, unknown field, invalid unit name. |
| `FORBIDDEN` | Unit not on the allowlist, tool disabled, or the account may not read the journal. A unit outside the allowlist always gets the same message, whether it exists or not: `service is not on the allowlist; list_services shows the allowed units` (without the hint when `list_services` is disabled). |
| `UNAVAILABLE` | A mandatory reading failed completely (for example `/proc/meminfo` unreadable). |
| `TIMEOUT` | The operation exceeded `server.timeout` or was cancelled. |
| `BUSY` | More than `calls_per_minute`, or no free slot before the timeout. |
| `OUTPUT_LIMIT` | The result cannot fit `max_response_bytes` even after dropping records. |
| `INTERNAL` | Unexpected failure; details stay on the server. |

## system_health `{}`

Reads CPU (one 1 s sample), memory and swap, every allowed mount and every **required** unit, then applies
deterministic rules. It never reads logs.

| Check | Warning | Critical | Notes |
| --- | --- | --- | --- |
| `CPU_BUSY` | >= 80 % | >= 95 % | Single sample: an instant value, not proof of sustained load. |
| `MEMORY_USED` | >= 80 % | >= 95 % | total minus available. |
| `DISK_USED` | >= 80 % | >= 90 % | Per allowed mount. |
| `INODES_USED` | >= 80 % | >= 90 % | When the filesystem reports inodes. |
| `SWAP_USED` | >= 50 % | >= 90 % | Skipped when there is no swap. |
| `SERVICE_REQUIRED` | `activating`, `deactivating` | `inactive`, `failed`, `not-found`, `masked` | Unknown states are `unknown`, never treated as running. |
| `DATA_MISSING` | | | `unknown` for each mandatory reading that failed. |

`overall` is the highest severity found (critical > warning > unknown > ok). `coverage` is `partial`
when any mandatory reading is missing, and then `overall` is never `ok`. Thresholds are configurable and
inclusive. Every executed check is listed, including ok ones (`threshold` is the warning level then).

```json
{
  "overall": "critical",
  "coverage": "complete",
  "checks": [
    {"id": "DISK_USED", "severity": "critical", "observed": 94, "threshold": 90, "evidence": "/",
     "recommendation": "Check disk usage of /: rotate or remove old logs, caches and backups, and find which directories grow."},
    {"id": "SERVICE_REQUIRED", "severity": "critical", "observed": "failed", "threshold": null,
     "evidence": "backend.service",
     "recommendation": "Check service_status and service_logs for backend.service; restart it only after finding the cause."},
    {"id": "MEMORY_USED", "severity": "ok", "observed": 41.2, "threshold": 80,
     "evidence": "memory (total minus available)", "recommendation": "No action needed."}
  ]
}
```

## system_info `{}`

```json
{"os": "linux", "distro": "Ubuntu 26.04.1 LTS", "kernel": "6.18.58.1-microsoft-standard-WSL2",
 "arch": "x86_64", "uptime_seconds": 38683, "logical_cpu_count": 8}
```

## cpu_stats `{ sample_ms?: 250-2000 = 1000 }`

`usage_pct` is the busy share of all CPUs over the sample, from the delta of cumulative counters; idle
and iowait are not work. Load averages are not percentages: compare them with `logical_cpu_count`.

```json
{"usage_pct": 0.5, "sample_ms": 500, "logical_cpu_count": 8, "load_1m": 1.67, "load_5m": 5.68, "load_15m": 5.57}
```

## memory_stats `{}`

`used_bytes` = `total_bytes` - `available_bytes`. Without swap, both swap sizes are `0` and
`swap_usage_pct` is `null`.

```json
{"total_bytes": 8589934592, "available_bytes": 2748779069, "used_bytes": 5841155523, "usage_pct": 68.0,
 "swap_total_bytes": 0, "swap_used_bytes": 0, "swap_usage_pct": null}
```

## disk_stats `{}`

Allowed mount points only. `usage_pct` = used / (used + available), `null` when that is 0; `available`
excludes blocks reserved for root, like `df`. A path that cannot be read is left out with a warning and
`status: partial`; a path that is not a mount point is reported with a `NOT_A_MOUNTPOINT` warning.

```json
{"mounts": [{"mount": "/", "fs_type": "ext4", "total_bytes": 1081101176832, "used_bytes": 4878704640,
  "available_bytes": 1021230116864, "usage_pct": 0.5, "inode_usage_pct": 0.2}]}
```

## top_processes `{ sort?: cpu|memory = cpu, limit?: 1-50 = 10, sample_ms?: 250-2000 = 1000 }`

CPU is the delta of user and system time over the sample; 100 means one full core and the value can
exceed 100. `name` is the kernel command name, sanitized and cut by the kernel to 15 characters (`docker-desktop-proxy` shows as `docker-desktop-`). Arguments and
environment are never read. Processes that exit during the sample (or whose PID is reused) are skipped
with a `PROCESSES_SKIPPED` warning.

```json
{"sort": "cpu", "sample_ms": 1000,
 "processes": [{"pid": 912, "name": "postgres", "cpu_pct": 37.5, "rss_bytes": 70418432}]}
```

## list_services `{}`

Only units on the allowlist, in configuration order. Unknown units appear as `not-found`.

```json
{"services": [
  {"unit": "nginx.service", "load_state": "loaded", "active_state": "active", "sub_state": "running", "required": true},
  {"unit": "postgresql.service", "load_state": "not-found", "active_state": "inactive", "sub_state": "dead", "required": false}]}
```

## service_status `{ service: string }`

From `systemctl show` with a fixed property set. Missing fields are `null`. `started_at` is the last time
the unit entered the active state.

```json
{"unit": "nginx.service", "load_state": "loaded", "active_state": "active", "sub_state": "running",
 "result": "success", "restart_count": 0, "started_at": "2026-12-13T07:57:16Z"}
```

## service_logs `{ service: string, lines?: 1-200 = 50, since?: 1m-24h = 30m, level?: all|warning|error = all }`

The most recent entries in the window, oldest first, from `journalctl --output=json`. `warning` covers
priorities 0 to 4, `error` 0 to 3. Each message is redacted, sanitized and cut to 4 KiB. The total number of
matching entries in the window is not reported.

```json
{"unit": "nginx.service", "returned_count": 1,
 "entries": [{"timestamp": "2026-12-10T10:42:00Z", "level": "error", "message": "connect() failed: Connection refused"}]}
```

Logs can be incomplete because of rotation, permissions or a missing journald; **no entries does not
prove there was no failure**. If the account cannot read system logs the call fails with `FORBIDDEN`;
without journald the status is `unavailable`. Applications that log only to files are not covered in v0.1.
