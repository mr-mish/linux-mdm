# One version for the server, the agent and its packages, from the VERSION
# file. Bump it for each release: agents update themselves to the version
# the server ships (see docs/install/upgrade.md).
VERSION ?= $(shell cat VERSION)
PKG_VERSION ?= $(VERSION)
# Every binary uses the FIPS 140-3 validated Go Cryptographic Module
# v1.26.0 (CMVP #5581) and starts in FIPS 140-3 mode. Needs Go 1.27.5+.
export GOFIPS140 ?= v1.26.0
LDFLAGS := -s -w -X github.com/mr-mish/linux-mdm/internal/version.Version=$(VERSION)
ARCHES  := amd64 arm64

.PHONY: all web build test test-pg cross packages deb rpm docs docs-serve

# Everything, including the web console that mdm-server embeds.
all: web build

# The admin console (Vue). Needs Node 20+. Without it, mdm-server still
# builds and serves a note in place of the console.
web:
	cd web && npm ci --no-audit --no-fund && npm run build

# The documentation site (VitePress, Node 20+) in docs/.vitepress/dist.
# The restriction reference is generated from the Go catalog first.
docs:
	go run ./internal/docgen
	cd docs && npm ci --no-audit --no-fund && npm run build

# Live preview of the documentation on http://localhost:5173.
docs-serve:
	cd docs && npm ci --no-audit --no-fund && npm run dev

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

# Agent packages for the fleet in dist/packages: .deb (Ubuntu, Debian,
# Raspberry Pi OS) and .rpm (Fedora) for amd64 and arm64. mdm-server serves
# this directory to devices (see install.sh).
packages: deb rpm

deb: cross
	@for arch in $(ARCHES); do \
		scripts/build-deb.sh $(PKG_VERSION) $$arch dist/linux-$$arch/mdm-agent dist/packages || exit 1; \
	done

# Needs rpmbuild (Fedora: rpm-build, Debian/Ubuntu: rpm).
rpm: cross
	scripts/build-rpm.sh $(PKG_VERSION) x86_64 dist/linux-amd64/mdm-agent dist/packages
	scripts/build-rpm.sh $(PKG_VERSION) aarch64 dist/linux-arm64/mdm-agent dist/packages
