# ServerDoctor build and test targets. Go is the only requirement; Docker is
# needed for test-docker and test-race (the race detector needs cgo/gcc).

VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)
DIST    := dist
GO      ?= go
GOIMAGE ?= golang:1.27

.PHONY: all build test vet fuzz test-integration test-docker test-race vuln release check clean

all: vet test build

build:
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o serverdoctor ./cmd/serverdoctor

test:
	$(GO) test ./...

vet:
	$(GO) vet ./...
	$(GO) vet -tags integration ./test/integration/
	$(GO) vet -tags docker ./test/docker/
	@test -z "$$(gofmt -l .)" || (echo "gofmt needed:"; gofmt -l .; exit 1)

# Short fuzzing of validators and redaction.
fuzz:
	$(GO) test ./internal/security/ -run '^$$' -fuzz '^FuzzRedactSanitize$$' -fuzztime 30s
	$(GO) test ./internal/security/ -run '^$$' -fuzz '^FuzzParseDuration$$' -fuzztime 15s
	$(GO) test ./internal/security/ -run '^$$' -fuzz '^FuzzAuthorizeService$$' -fuzztime 15s
	$(GO) test ./internal/app/ -run '^$$' -fuzz '^FuzzCall$$' -fuzztime 30s

# Real host: systemd, journald, /proc (and the performance targets).
test-integration:
	$(GO) test -tags integration -count=1 -v ./test/integration/

# T-08 (SSH) and T-10 (no systemd, arm64) in containers.
test-docker:
	$(GO) test -tags docker -count=1 -v ./test/docker/

# go test -race needs cgo; run it in the official Go image.
test-race:
	docker run --rm --user $$(id -u):$$(id -g) -e HOME=/tmp -e GOCACHE=/tmp/gocache \
	  -e GOTOOLCHAIN=local -e GOMODCACHE=/go/pkg/mod -v $$($(GO) env GOMODCACHE):/go/pkg/mod \
	  -v $(CURDIR):/src -w /src $(GOIMAGE) go test -race -count=1 ./...

vuln:
	$(GO) run golang.org/x/vuln/cmd/govulncheck@latest ./...

# Static binaries for linux/amd64 and linux/arm64 plus SHA-256 sums.
release:
	VERSION=$(VERSION) ./scripts/build-release.sh

# Everything required before a release.
check: vet test test-race fuzz vuln test-integration test-docker

clean:
	rm -rf $(DIST) serverdoctor
