#!/usr/bin/env bash
# Builds static ServerDoctor binaries for linux/amd64 and linux/arm64 into
# dist/, with SHA-256 sums. Usage: VERSION=v0.1.0 scripts/build-release.sh
set -euo pipefail

cd "$(dirname "$0")/.."
VERSION="${VERSION:-$(git describe --tags --always --dirty 2>/dev/null || echo dev)}"
DIST=dist
GO="${GO:-go}"

rm -rf "$DIST"
mkdir -p "$DIST"

for arch in amd64 arm64; do
  name="serverdoctor_${VERSION}_linux_${arch}"
  echo "building $name"
  CGO_ENABLED=0 GOOS=linux GOARCH="$arch" "$GO" build -trimpath \
    -ldflags "-s -w -X main.version=${VERSION}" \
    -o "$DIST/$name/serverdoctor" ./cmd/serverdoctor
  cp README.md LICENSE CHANGELOG.md SECURITY.md "$DIST/$name/"
  cp configs/config.example.yaml "$DIST/$name/config.example.yaml"
  tar -C "$DIST" --owner=0 --group=0 --numeric-owner -czf "$DIST/$name.tar.gz" "$name"
  # A plain binary is published too, for a quick install with curl.
  cp "$DIST/$name/serverdoctor" "$DIST/serverdoctor_linux_${arch}"
  rm -rf "${DIST:?}/$name"
done

# The binaries must be static (no dynamic loader).
for arch in amd64 arm64; do
  if command -v file >/dev/null && file "$DIST/serverdoctor_linux_${arch}" | grep -q "dynamically linked"; then
    echo "error: serverdoctor_linux_${arch} is not static" >&2
    exit 1
  fi
done

(cd "$DIST" && sha256sum -- *.tar.gz serverdoctor_linux_* > SHA256SUMS)
cat "$DIST/SHA256SUMS"
