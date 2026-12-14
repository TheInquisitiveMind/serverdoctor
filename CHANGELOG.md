# Changelog

## v0.1.0

First release of ServerDoctor: read-only Linux diagnostics for MCP clients and the command line.

- Nine MCP tools over STDIO, locally or through SSH: `system_health`, `system_info`, `cpu_stats`,
  `memory_stats`, `disk_stats`, `top_processes`, `list_services`, `service_status`, `service_logs`.
- Common result envelope (`schema_version` 1.0) with `status`, `warnings` and `truncated`;
  JSON Schema for every input and output; `readOnlyHint` annotations.
- Deterministic health rules (CPU, memory, swap, disks, inodes, required services) with
  configurable inclusive thresholds and `coverage`.
- Security: no shell and no exec tool, strict argument validation, unit and mount allowlists,
  trusted program paths with an empty environment, redaction of known secret formats,
  removal of control characters, metadata-only audit log.
- Limits: 10 s timeout (max 30 s), 4 concurrent calls, 60 calls per minute, 64 KiB per result
  including its text copy, 200 log lines, 4 KiB per log entry, 24 h log window.
- CLI: `serve`, `health`, `info`, `report`, `doctor`, `call`, `tools`, `config validate`, `version`;
  exit codes 0/1/2/3 for health and report.
- Static binaries for linux/amd64 and linux/arm64.
