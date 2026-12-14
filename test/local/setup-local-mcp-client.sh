#!/usr/bin/env bash
# Local acceptance test with a real MCP client on THIS machine.
#
# Installs ServerDoctor exactly as the README describes (binary in /usr/local/bin, config in
# /etc/serverdoctor, dedicated account without sudo), then lets one desktop user start
# "serverdoctor serve" and "serverdoctor doctor" as that account without a password, so a local
# MCP client can launch it over STDIO with the account's limited permissions. Nothing is opened
# on the network: the SSH path is covered by test/docker (T-08).
#
#   sudo bash test/local/setup-local-mcp-client.sh install [desktop-user]
#   sudo bash test/local/setup-local-mcp-client.sh journal   # optional: let the account read the journal
#   sudo bash test/local/setup-local-mcp-client.sh remove    # undo everything above
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BIN=/usr/local/bin/serverdoctor
CONF_DIR=/etc/serverdoctor
CONF="$CONF_DIR/config.yaml"
SUDOERS=/etc/sudoers.d/serverdoctor-local-test
ACCOUNT=serverdoctor
ACCOUNT_HOME=/var/lib/serverdoctor

if [ "$(id -u)" -ne 0 ]; then
  echo "Run it with sudo." >&2
  exit 1
fi

install_all() {
  local desktop_user="${1:-${SUDO_USER:-}}"
  if [ -z "$desktop_user" ] || [ "$desktop_user" = root ]; then
    echo "Give the desktop user that runs the MCP client: sudo bash $0 install <user>" >&2
    exit 1
  fi
  if [ ! -x "$REPO/serverdoctor" ]; then
    echo "Build the binary first: go build -o serverdoctor ./cmd/serverdoctor" >&2
    exit 1
  fi

  echo "== binary and configuration"
  install -m 0755 -o root -g root "$REPO/serverdoctor" "$BIN"
  install -d -m 0755 -o root -g root "$CONF_DIR"
  local tmp
  tmp="$(mktemp)"
  cat >"$tmp" <<'YAML'
# ServerDoctor on the local WSL machine (local acceptance test with a real MCP client).
server:
  name: wsl-local
collectors:
  services: true
  logs: true
security:
  allowed_mounts: ["/"]
  allowed_services:
    - {unit: cron.service, required: true}
    - {unit: systemd-journald.service, required: true}
    - {unit: nginx.service, required: false}   # not installed here: shows how a missing unit looks
YAML
  install -m 0644 -o root -g root "$tmp" "$CONF"
  rm -f "$tmp"
  "$BIN" config validate --config "$CONF"

  echo "== account $ACCOUNT"
  if getent passwd "$ACCOUNT" >/dev/null; then
    echo "account exists"
  else
    useradd --system --create-home --home-dir "$ACCOUNT_HOME" --shell /bin/sh "$ACCOUNT"
  fi
  id "$ACCOUNT"

  echo "== sudo rule for $desktop_user (serve and doctor only, as $ACCOUNT)"
  tmp="$(mktemp)"
  printf '%s ALL=(%s) NOPASSWD: %s serve, %s doctor\n' "$desktop_user" "$ACCOUNT" "$BIN" "$BIN" >"$tmp"
  if ! visudo -c -f "$tmp"; then
    rm -f "$tmp"
    echo "The sudo rule did not pass visudo; nothing was installed in /etc/sudoers.d." >&2
    exit 1
  fi
  install -m 0440 -o root -g root "$tmp" "$SUDOERS"
  rm -f "$tmp"
  cat "$SUDOERS"

  echo "== doctor as $ACCOUNT"
  sudo -u "$ACCOUNT" "$BIN" doctor || true
}

case "${1:-}" in
  install)
    install_all "${2:-}"
    ;;
  journal)
    usermod -aG systemd-journal "$ACCOUNT"
    id "$ACCOUNT"
    ;;
  remove)
    rm -f "$SUDOERS"
    if getent passwd "$ACCOUNT" >/dev/null; then
      userdel --remove "$ACCOUNT" 2>/dev/null || userdel "$ACCOUNT"
    fi
    rm -rf "$ACCOUNT_HOME"
    rm -f "$BIN"
    rm -rf "$CONF_DIR"
    echo "removed"
    ;;
  *)
    echo "usage: sudo bash $0 install [desktop-user] | journal | remove" >&2
    exit 2
    ;;
esac
