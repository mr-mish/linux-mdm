VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X github.com/mr-mish/linux-mdm/internal/version.Version=$(VERSION)
ARCHES  := amd64 arm64

.PHONY: all web build test test-pg cross

# Everything, including the web console that mdm-server embeds.
all: web build

# The admin console (Vue). Needs Node 20+. Without it, mdm-server still
# builds and serves a note in place of the console.
web:
	cd web && npm ci --no-audit --no-fund && npm run build

build:
	go build -trimpath -ldflags "$(LDFLAGS)" -o bin/ ./cmd/...

test:
	go test -race ./...

# Runs store and end-to-end tests against Postgres too.
test-pg:
	MDM_TEST_DATABASE_URL=$${MDM_TEST_DATABASE_URL:-postgres://mdm:mdm@localhost:5432/mdm?sslmode=disable} go test -race -count=1 ./...

# Static agent and CLI binaries for laptops/VMs (amd64) and Raspberry Pis (arm64).
cross:
	@for arch in $(ARCHES); do \
		CGO_ENABLED=0 GOOS=linux GOARCH=$$arch go build -trimpath -ldflags "$(LDFLAGS)" -o dist/linux-$$arch/ ./cmd/... || exit 1; \
	done
