# ServerDoctor

Read-only diagnostics of a Linux server for AI assistants (over the Model Context Protocol) and for
people (over a plain CLI).

ServerDoctor is one static Go binary. An MCP client starts it on demand, locally or through `ssh -T`,
and talks to it over STDIO. It reads `/proc`, `statfs`, `systemctl show` and `journalctl`, and returns
structured, size-limited, redacted results. It has no AI model of its own, no database, no daemon, and it
opens no network port.

```
MCP client / AI assistant  --ssh -T-->  serverdoctor serve  -->  /proc, /sys, systemd, journald
                                         (read-only, allowlists, limits, audit)
```

- **9 tools:** `system_health`, `system_info`, `cpu_stats`, `memory_stats`, `disk_stats`,
  `top_processes`, `list_services`, `service_status`, `service_logs`.
- **Read-only by construction:** there is no exec or shell tool, programs are started without a shell
  from trusted paths, and nothing on the host is ever changed.
- **Controlled access:** only the mount points and systemd units listed in the configuration are
  visible; arguments are strictly validated; denials do not reveal whether a unit exists.
- **Safe output:** known secret formats are redacted, control characters removed, process arguments and
  environment are never read, and log text is marked as untrusted data.
- **Limits:** timeout, concurrency, rate, output size, log lines and log age are bounded.
- **Honest results:** missing data is `null` or `unknown`, never zero or "ok"; partial results say so.

Platforms: Linux amd64 and arm64. Hosts without systemd are supported (service tools report
`unavailable`).

## Contents

- [Quick start](#quick-start)
- [Install on a server](#install-on-a-server)
- [Connect an MCP client through SSH](#connect-an-mcp-client-through-ssh)
- [CLI](#cli)
- [Tools](#tools)
- [Configuration](#configuration)
- [Security](#security)
- [Update and rollback](#update-and-rollback)
- [Development](#development)

## Quick start

Try it locally on any Linux machine with Go 1.27 or newer:

```bash
CGO_ENABLED=0 go build -trimpath -o serverdoctor ./cmd/serverdoctor
./serverdoctor health          # uses defaults when /etc/serverdoctor/config.yaml does not exist
./serverdoctor call top_processes '{"sort":"memory","limit":5}'
```

```
Health of wsl-dev: OK (coverage complete)
Collected 2026-12-14T06:04:37Z in 1001 ms

  OK        CPU_BUSY          cpu (single 1 s sample)          0.1% (threshold 80%)
  OK        MEMORY_USED       memory (total minus available)   11.4% (threshold 80%)
  OK        DISK_USED         /                                0.5% (threshold 80%)
  OK        INODES_USED       /                                0.2% (threshold 80%)
  OK        SWAP_USED         swap                             0.0% (threshold 50%)
  OK        SERVICE_REQUIRED  cron.service                     active
  OK        SERVICE_REQUIRED  systemd-journald.service         active
```

## Install on a server

Release archives for `linux_amd64` and `linux_arm64` come with a `SHA256SUMS` file. Verify the sum,
then, as an administrator:

```bash
sha256sum --check --ignore-missing SHA256SUMS
sudo install -m 0755 -o root -g root serverdoctor /usr/local/bin/serverdoctor
sudo install -d -m 0755 /etc/serverdoctor
sudo install -m 0644 -o root -g root config.example.yaml /etc/serverdoctor/config.yaml
sudoedit /etc/serverdoctor/config.yaml        # set the alias, mounts and services
serverdoctor config validate
```

Create a dedicated account without sudo. It needs a shell (`/bin/sh`) only because sshd runs the forced
command through it; the SSH setup below never gives it an interactive shell.

```bash
sudo useradd --system --create-home --home-dir /var/lib/serverdoctor --shell /bin/sh serverdoctor
```

Logs of system units are readable only to members of `systemd-journal` (or `adm`). That access covers
the **whole** journal, not just the allowlisted units: the allowlist limits what ServerDoctor returns,
not what the account can read. Decide whether that is acceptable; if not, leave the account out of the
group and set `collectors.logs: false`.

```bash
sudo usermod -aG systemd-journal serverdoctor    # optional, see above
sudo -u serverdoctor serverdoctor doctor
```

`doctor` checks the account (root, sudo or docker groups), the configuration file permissions, every
collector, every allowed mount and unit, and journal access. It exits 0 when nothing blocks diagnostics.

No systemd unit is needed: the program runs only while an MCP session is open.

## Connect an MCP client through SSH

SSH carries the STDIO stream, so no new port is opened. Use a dedicated key that can do nothing except
start `serverdoctor serve`.

**1. On your workstation**, create the key:

```bash
ssh-keygen -t ed25519 -f ~/.ssh/serverdoctor_prod -C serverdoctor-prod
```

**2. On the server**, authorize it in a root-owned file the agent account cannot edit, with a forced
command and `restrict` (no PTY, no forwarding of any kind, no user rc):

```bash
sudo install -d -m 0755 /etc/ssh/authorized_keys
echo 'restrict,command="/usr/local/bin/serverdoctor serve" ssh-ed25519 AAAA...your-public-key... serverdoctor-prod' \
  | sudo tee /etc/ssh/authorized_keys/serverdoctor
sudo chmod 0644 /etc/ssh/authorized_keys/serverdoctor
```

and add `/etc/ssh/sshd_config.d/serverdoctor.conf`, which also forbids every login method that could
bypass the restrictions:

```
Match User serverdoctor
    AuthorizedKeysFile /etc/ssh/authorized_keys/%u
    AuthenticationMethods publickey
    PasswordAuthentication no
    KbdInteractiveAuthentication no
    PermitTTY no
    AllowTcpForwarding no
    AllowAgentForwarding no
    X11Forwarding no
    PermitTunnel no
    ForceCommand /usr/local/bin/serverdoctor serve
```

```bash
sudo sshd -t && sudo systemctl reload ssh     # the unit is sshd on RHEL-like systems
```

If sshd runs without PAM and refuses the account as locked, run `sudo usermod -p '*' serverdoctor`
(still no usable password). To revoke access, delete the line from `/etc/ssh/authorized_keys/serverdoctor`.

**3. Verify the host key out of band** (compare with `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`
run on the server), then add it to `~/.ssh/known_hosts`. Clients connect with
`StrictHostKeyChecking=yes`, so an unknown or changed host key stops the connection.

**4. Configure the client.** For clients that use an `mcpServers` file (Claude Desktop and others):

```json
{
  "mcpServers": {
    "production-server": {
      "command": "ssh",
      "args": ["-T", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
               "-o", "IdentitiesOnly=yes", "-i", "~/.ssh/serverdoctor_prod",
               "serverdoctor@203.0.113.10", "/usr/local/bin/serverdoctor", "serve"]
    }
  }
}
```

With Claude Code:

```bash
claude mcp add production-server -- ssh -T -o BatchMode=yes -o StrictHostKeyChecking=yes -o IdentitiesOnly=yes -i ~/.ssh/serverdoctor_prod serverdoctor@203.0.113.10 /usr/local/bin/serverdoctor serve
```

On Windows the same works with the built-in OpenSSH client (`ssh.exe`); use the full key path such as
`C:\\Users\\you\\.ssh\\serverdoctor_prod` in JSON. To run it on the local machine instead, use
`"command": "/usr/local/bin/serverdoctor", "args": ["serve"]`.

Then ask, for example: *"Why does my site return 502?"* A good client calls `system_health` first, then
`service_status` and `service_logs` for the failing unit and `disk_stats` to confirm a hypothesis.

## CLI

| Command | What it does |
| --- | --- |
| `serverdoctor serve` | MCP server on STDIO. Nothing but MCP messages is written to stdout. |
| `serverdoctor health [--format json]` | Health checks and recommendations; human readable text by default. |
| `serverdoctor info [--format json]` | Host identification. |
| `serverdoctor report [--format json]` | `system_info` and `system_health` together. |
| `serverdoctor doctor [--format json]` | Collector availability and account permissions. |
| `serverdoctor call TOOL ['{"arg":"value"}']` | Runs one tool with the same validation and policy as MCP; prints the JSON result. |
| `serverdoctor tools` | Tools enabled by the configuration. |
| `serverdoctor config validate` | Validates types, limits and consistency of the configuration. |
| `serverdoctor version` | Binary version, Go version, platform and schema version. |

Every command accepts `--config PATH` (default `/etc/serverdoctor/config.yaml`).

Exit codes of `health` and `report`: **0** ok, **1** warning, **2** critical, **3** unknown or execution
error. A partial result keeps 1 or 2 when a problem was found. Other commands: 0 success, 3 error. This
makes scripts and cron checks simple:

```bash
serverdoctor health --format json > /tmp/health.json || echo "attention needed: exit $?"
```

## Tools

All tools return the same envelope; `data` is the tool specific object, or `null` when there is no
result. Full contracts with examples: [docs/tools.md](docs/tools.md).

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

| Tool | Input | Data |
| --- | --- | --- |
| `system_health` | `{}` | `overall` (ok, warning, critical, unknown), `coverage` (complete, partial), `checks[]` with `id`, `severity`, `observed`, `threshold`, `evidence`, `recommendation`. Reads CPU (1 s sample), memory, swap, allowed disks and required units; never logs. |
| `system_info` | `{}` | `os`, `distro`, `kernel`, `arch`, `uptime_seconds`, `logical_cpu_count` |
| `cpu_stats` | `sample_ms` 250-2000 (1000) | `usage_pct`, `sample_ms`, `logical_cpu_count`, `load_1m`, `load_5m`, `load_15m` |
| `memory_stats` | `{}` | `total_bytes`, `available_bytes`, `used_bytes` (total minus available), `usage_pct`, swap totals, `swap_usage_pct` (null without swap) |
| `disk_stats` | `{}` | `mounts[]`: `mount`, `fs_type`, bytes, `usage_pct` = used/(used+available), `inode_usage_pct` |
| `top_processes` | `sort` cpu or memory, `limit` 1-50 (10), `sample_ms` | `processes[]`: `pid`, `name` (kernel command name, cut to 15 characters), `cpu_pct` (100 = one core), `rss_bytes` |
| `list_services` | `{}` | `services[]`: allowlisted units with states and `required` |
| `service_status` | `service` | `unit`, `load_state`, `active_state`, `sub_state`, `result`, `restart_count`, `started_at` |
| `service_logs` | `service`, `lines` 1-200 (50), `since` 1m-24h (30m), `level` all, warning or error | `unit`, `returned_count`, `entries[]` oldest first: `timestamp`, `level`, `message` |

Tool errors are MCP results with `isError: true` and a short text `CODE: message`, where CODE is one of
`INVALID_ARGUMENT`, `FORBIDDEN`, `UNAVAILABLE`, `TIMEOUT`, `BUSY`, `INTERNAL`, `OUTPUT_LIMIT`.
`list_services`, `service_status` and `service_logs` exist only when their collector is enabled.

## Configuration

[configs/config.example.yaml](configs/config.example.yaml) documents every key. Without a file,
ServerDoctor uses the alias `local`, the mount `/`, and no service or log tools. A file with an unknown
key, a duplicated key or unit, or a value outside the limits stops the program.

| Setting | Default | Allowed |
| --- | --- | --- |
| `server.timeout` | 10s | 1s-30s per operation |
| `server.max_concurrent` | 4 | 1-4 calls per process (more wait in a queue until the timeout) |
| `server.calls_per_minute` | 60 | 1-60 started per minute per process |
| `security.max_response_bytes` | 65536 | 8192-65536 bytes per result, including its text copy |
| `security.max_log_lines` | 200 | 1-200 |
| `security.max_log_age` | 24h | 1m-24h |
| `health.*` | see example | 0 < warning < critical <= 100, a value equal to a threshold triggers it |

Limits are per process. Several SSH sessions each have their own; they are not global limits.

When a result does not fit, whole records are dropped (the oldest log entries, the least loaded processes,
ok checks), `truncated` becomes `true`, and the JSON is never cut.

## Security

The full threat model, mitigations and residual risks are in [SECURITY.md](SECURITY.md). In short:

- The trust boundary ends at the agent process. The AI client cannot grant itself any permission;
  nothing in tool output can change the policy.
- No shell, no exec tool, no general file reading. Programs come from `/usr/bin`, `/bin`, `/usr/sbin`
  or `/sbin` only, must be root owned and not group or world writable, and run with an empty
  environment, no pager and their own process group, which is killed on timeout or cancellation.
- Unit names are plain names from the allowlist (no globs, options, escapes or control characters);
  they are checked before any program starts.
- Process names come from `/proc/<pid>/stat`; `cmdline` and `environ` are never opened.
- Redaction of passwords, tokens, Authorization headers, private keys, URL credentials and common API
  key formats. It reduces risk but cannot find every secret.
- Data sent to an AI client may leave the server according to that client's policy.
- The audit log on stderr has only request id, tool, outcome, duration and error code.

## Update and rollback

1. Download the new archive and `SHA256SUMS`; verify the sum.
2. Keep the current binary and configuration: `sudo cp /usr/local/bin/serverdoctor /usr/local/bin/serverdoctor.prev`.
3. Replace atomically: `sudo install -m 0755 serverdoctor /usr/local/bin/serverdoctor.new && sudo mv /usr/local/bin/serverdoctor.new /usr/local/bin/serverdoctor`.
4. Check: `serverdoctor config validate && sudo -u serverdoctor serverdoctor doctor`.
5. Roll back with `sudo mv /usr/local/bin/serverdoctor.prev /usr/local/bin/serverdoctor`.

Running sessions keep the old binary until they end; new sessions use the new one.

## Development

| Target | Command without make |
| --- | --- |
| `make test` | `go test ./...` |
| `make vet` | `go vet ./...` and `gofmt -l .` |
| `make test-integration` | `go test -tags integration -v ./test/integration/` (real systemd, journald, performance targets) |
| `make test-docker` | `go test -tags docker -v ./test/docker/` (SSH and no-systemd hosts, arm64 under QEMU) |
| `make test-race` | `go test -race ./...` inside the `golang` image (needs cgo) |
| `make fuzz` | short fuzzing of validators, redaction and tool calls |
| `make vuln` | `govulncheck ./...` |
| `make release` | `scripts/build-release.sh`: static linux/amd64 and linux/arm64 builds with SHA-256 sums |

Layout: `cmd/serverdoctor` (entry point), `internal/config`, `internal/model` (public contract),
`internal/security` (policy, redaction), `internal/collectors` (host, systemd, journal),
`internal/health` (rules), `internal/app` (use cases shared by MCP and CLI: validation, limits, timeout,
audit), `internal/mcp` (tool registration on the official Go SDK), `internal/cli`.
Acceptance tests T-01 to T-10 are listed with their results in [docs/acceptance.md](docs/acceptance.md).

## License

MIT, see [LICENSE](LICENSE).
