.PHONY: build test test-short vet check audit dist notices
VERSION ?= 0.1.9
GOFLAGS := -mod=readonly -buildvcs=false
GOWORK := off
export GOFLAGS GOWORK

build:
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.version=$(VERSION)" -o plugin .

# The full suite starts a NetBird control plane, NetBird peers and an ACME
# test CA in process; it needs no network beyond the Go module proxy.
test:
	python3 -m unittest discover -s scripts -p 'test_*.py'
	go test -race ./...

# Unit tests only: skips the control plane, the peers and the ACME CA.
test-short:
	go test -short ./...

vet:
	go vet ./...

check: test vet
	test -z "$$(gofmt -l .)"

# Scans the plugin binary at symbol level. The pinned govulncheck must be
# built with the module's Go toolchain to read its sources. Findings that
# only NetBird can fix are listed, with reasons, in
# scripts/known_vulnerabilities.json; anything else fails.
audit:
	mkdir -p .build
	GOTOOLCHAIN=$$(go env GOVERSION) GOFLAGS= go run golang.org/x/vuln/cmd/govulncheck@v1.8.0 -scan symbol -format json . > .build/govulncheck.json
	python3 scripts/audit.py .build/govulncheck.json

dist:
	python3 scripts/dist.py $(VERSION)

# License texts for the bare binaries of a release, all platforms in one file.
notices:
	mkdir -p .build
	python3 scripts/dist.py --notices .build/THIRD_PARTY_NOTICES.txt
