# Acceptance tests

Every acceptance test of the specification is automated. This page maps each one to the tests that
cover it and records the last run.

| ID | Requirement | Tests | Command |
| --- | --- | --- | --- |
| T-01 | STDIO start and `tools/list`: 9 tools with full configuration, nothing else on stdout | `mcp.TestListTools`, `mcp.TestDisabledToolsNotRegistered`, `main.TestServeStdoutIsPureMCP` (raw JSON-RPC against the built binary; every stdout line must be JSON-RPC), `main.TestServeWithSDKClient`, `cli.TestServeEOF` | `go test ./...` |
| T-02 | Every tool with valid input: schema, types and units match the contract | `mcp.TestCallEveryTool` (validates `structuredContent` against the served `outputSchema`, and the text copy), `mcp.TestOutputSchemaEnvelope`, `mcp.TestWireValues`, `app.TestEnvelope`, collector unit tests | `go test ./...` |
| T-03 | Unknown fields, out-of-range values, foreign unit: rejected, no subprocess | `app.TestRejectedInputStartsNoSubprocess` (24 cases, asserts zero subprocess calls and one audit record each), `mcp.TestErrorsOverMCP`, `security.TestAuthorizeService`, `config.TestInvalidConfigs`, `FuzzCall` | `go test ./...`, `make fuzz` |
| T-04 | Fixtures RAM 80 % and 95 %, disk 90 %, inodes 100 %: boundary rules and aggregation | `health.TestBoundaries` (13 boundary cases), `health.TestSpecScenario`, `health.TestDataMissing`, `health.TestServiceStates`, `app.TestHealthEndToEnd` | `go test ./internal/health/ ./internal/app/` |
| T-05 | No journald, permission denied, vanishing process: clear error or partial, no panic, no false ok | `collectors.TestJournalForbiddenAndUnavailable`, `collectors.TestReadProcessesFixture`, `collectors.TestTopProcesses`, `collectors.TestNoSystemd`, `app.TestPartialData` | `go test ./...` |
| T-06 | Log with a test token and control characters: known pattern masked, no secret in audit | `security.TestRedactKnownPatterns` (16 formats), `security.TestSanitize`, `security.TestCleanUntrustedRedactsAcrossEscapes`, `app.TestAuditHasNoSecrets`, `FuzzRedactSanitize` | `go test ./...`, `make fuzz` |
| T-07 | Large log, timeout, cancellation, too many calls: limits, valid JSON, subprocess ends | `app.TestLargeLogRespectsOutputLimit`, `app.TestHugeLogMessagesAreCheap`, `app.TestHealthOutputLimitKeepsProblems`, `app.TestTimeout`, `app.TestRateLimit`, `app.TestConcurrencyLimit`, `collectors.TestExecRunnerKillsOnTimeout` (a real `sleep 30` is killed) | `go test ./...` |
| T-08 | SSH client with the allowed and a foreign key: allowed works, others refused, no shell | `docker.TestSSH`: allowed key runs MCP (9 tools); foreign key, password login and an unknown host key are refused; a shell command still runs only `serverdoctor serve`; PTY and forwarding are refused | `make test-docker` |
| T-09 | CLI `health` with every status: consistent JSON and exit code 0/1/2/3 | `cli.TestHealthExitCodes` (ok, warning, critical, critical service, unknown, partial with warning, partial with critical), `cli.TestHealthExecutionErrorIs3`, `cli.TestReport` | `go test ./internal/cli/` |
| T-10 | Linux amd64 and arm64, with and without systemd: basic metrics work, missing services explicit | `integration.TestRealHost`, `integration.TestRealSystemd` (real systemd and journald), `docker.TestSSH/T-10` (Alpine without systemd or journald), `docker.TestArm64` (arm64 binary on an arm64 userland); CI runs natively on `ubuntu-24.04` and `ubuntu-24.04-arm` | `make test-integration`, `make test-docker` |

## Last run: 2026-12-14

Environment: Ubuntu 26.04.1 LTS on WSL2 (kernel 6.18, x86_64, 8 logical CPUs, systemd 259), Go 1.27.5,
MCP Go SDK v1.9.1, Docker 29.9.3; Alpine 3.25 containers for SSH and no-systemd tests; arm64 under QEMU.

| Check | Result |
| --- | --- |
| `go vet ./...`, `gofmt` | clean |
| `go test ./...` | pass |
| `go test -race ./...` (in `golang:1.27`) | pass |
| Fuzzing: redaction and sanitization, durations, unit authorization, tool calls | pass; found that `0d` was accepted as a duration, fixed, kept as a regression seed |
| `govulncheck ./...` | no vulnerabilities found |
| Integration on real systemd and journald | pass |
| T-08 and T-10 in Docker, arm64 | pass |
| Static binaries | `CGO_ENABLED=0`, linux/amd64 and linux/arm64 |

### Non-functional targets

Measured by `integration.TestPerformanceTargets` on the host above. The reference VPS in the
specification (2 vCPU, 2 GiB RAM) is slower; these numbers show the margin, they are not a VPS benchmark.

| Target | Specification | Measured |
| --- | --- | --- |
| Start and MCP initialize | <= 1 s | 11 ms |
| RSS at rest | <= 40 MiB | 15 MiB after a series of calls |
| p95 `system_info` / `memory_stats` | <= 500 ms | 1.1 ms / 0.6 ms |
| p95 `cpu_stats` with a 1 s sample | <= 2 s | 1.005 s |
| p95 `system_health` | <= 5 s | 1.004 s |

### Still to do on a real server

The Definition of Done requires a run on a real VPS: install the binary, validate the configuration,
connect an MCP client through SSH and diagnose with limited permissions. That needs a target server and
is not part of the automated suite.
