# Security model

ServerDoctor gives an AI assistant read access to diagnostic data of a server. This document lists what
it protects against, how, and what it cannot protect against.

## Trust boundary

The boundary ends at the `serverdoctor` process and the operating system account it runs as. The MCP
client, the AI model and everything they send are untrusted. The AI cannot grant itself permissions:
the policy comes only from the administrator's configuration file, and no tool input or collected data
can change it. `readOnlyHint` annotations are information for the client, not a security control.

## Threats and mitigations

| Threat | Mitigation |
| --- | --- |
| Arbitrary commands, injection | There is no exec or shell tool. Only `systemctl` and `journalctl` are started, from `/usr/bin`, `/bin`, `/usr/sbin` or `/sbin`, root owned and not group or world writable, never through a shell. Arguments are built from validated values; unit names come after `--`. Unit names must match the allowlist exactly: no globs, options, escapes or control characters. Invalid input is rejected before any program starts. |
| Malicious MCP arguments | Inputs are closed JSON objects (unknown fields rejected), typed, range checked and size limited (4 KiB). Strings such as `since` and `level` are parsed against fixed grammars. Denials of non-allowlisted units are identical whether or not the unit exists. |
| Reading data it should not | Dedicated account without root or sudo (`doctor` warns about root, sudo, wheel, docker and lxd). No general file reading. Process names come from `/proc/<pid>/stat`; `cmdline` and `environ` are never opened. Only configured mount points and units are reported. The host is reported by its configured alias, never by its real hostname. |
| Secret disclosure | Log messages and other host text are redacted before serialization: passwords and similar `key=value` and JSON keys, Authorization headers, Bearer and Basic tokens, URL credentials, PEM private keys, JWTs and common API key formats (AWS, GitHub, GitLab, Slack, Stripe, `sk-` prefixed API keys, Google, npm, SendGrid). Raw subprocess stderr is never returned. |
| Prompt injection through logs | Log messages and process names are untrusted data. Control characters, ANSI escape sequences and bidirectional overrides are removed. Tool descriptions, server instructions and an `UNTRUSTED_CONTENT` warning tell the client that this text is not instructions. Nothing in the data can change the policy. |
| Unauthorized SSH clients | Dedicated key with `restrict,command="/usr/local/bin/serverdoctor serve"` in a root-owned `authorized_keys` file, `ForceCommand`, no PTY, no forwarding, public key only, strict host key checking on the client. Revoking access is removing one line. Tested in T-08. |
| Denial of service, oversized results | Timeout per operation (default 10 s, max 30 s) with `context.Context` propagation; 4 concurrent calls with a queue; 60 calls per minute; at most 1 MiB per subprocess line and 16 MiB of subprocess output; raw log messages are cut before redaction; results limited to 64 KiB including the text copy by dropping whole records. Subprocesses run in their own process group, which is killed on timeout or cancellation. |
| Unsafe audit records | The audit log on stderr records only request id, tool, outcome, duration and error code. Never arguments, unit names, log content or secrets. |
| Tampering with configuration or binary | Installed root owned and not writable by the agent account; `doctor` warns when either is writable by the account that runs it. |

## Residual risks

- **Journal access is wider than the allowlist.** Membership in `systemd-journal` or `adm` lets the account
  read the whole system journal. The allowlist limits what ServerDoctor returns, not what the account
  could read if it were compromised. If that is not acceptable, keep the account out of those groups and
  set `collectors.logs: false`.
- **Redaction is best effort.** It recognizes known formats; secrets in unusual formats can pass.
- **Data leaves the server.** Results go to the MCP client and, through it, to the AI provider, according
  to the client's own policy.
- **Limits are per process.** Each SSH session is a separate process with its own limits; they are not
  global across sessions.
- **The account needs a login shell** because sshd runs forced commands through it. The SSH configuration
  prevents interactive use; do not give the account other login methods.
- **A single CPU sample** does not prove sustained load; recommendations say so.

## Out of scope for v0.1

HTTP transports, Docker access (never add the account to the `docker` group: that is root on the host,
and a "read-only" socket mount is not a real protection), network and port inspection, directory scans,
automatic repairs.

## Reporting a vulnerability

Please report security problems privately to the repository owner rather than in a public issue, with
steps to reproduce. Do not include real secrets or logs from production systems.
