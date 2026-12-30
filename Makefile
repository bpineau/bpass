.PHONY: build build-check clean fmt ascii mod vet lint vuln test check

build:
	go build -o bpass .

build-check:
	@tmp=$$(mktemp); GOOS=darwin GOARCH=arm64 go build -o "$$tmp" .; rc=$$?; rm -f "$$tmp"; exit $$rc
	@tmp=$$(mktemp); GOOS=linux GOARCH=amd64 go build -o "$$tmp" .; rc=$$?; rm -f "$$tmp"; exit $$rc

clean:
	rm -f bpass

fmt:
	@unfmt=$$(gofmt -l .) || exit $$?; if [ -n "$$unfmt" ]; then printf 'unformatted files:\n%s\n' "$$unfmt" >&2; exit 1; fi

ascii:
	@LC_ALL=C grep -rn "[^ -~$$(printf '\t')]" *.go README.md AGENTS.md LICENSE go.mod Makefile .golangci.yml .gitignore .gitattributes .github/workflows/ci.yml testdata/golden/README.md testdata/golden/store/.age-recipients testdata/golden/store/.gitattributes testdata/golden/store-multi/.age-recipients testdata/golden/store-multi/.gitattributes; rc=$$?; if [ "$$rc" -eq 0 ]; then echo "non-ASCII characters found" >&2; exit 1; elif [ "$$rc" -ne 1 ]; then echo "ascii check failed (grep exit $$rc)" >&2; exit "$$rc"; fi

mod:
	go mod tidy -diff

vet:
	GOOS=darwin go vet ./...
	GOOS=linux go vet ./...
	GOOS=freebsd go vet ./...
	GOOS=openbsd go vet ./...

lint:
	GOOS=darwin golangci-lint run ./...
	GOOS=linux golangci-lint run ./...
	GOOS=darwin staticcheck ./...
	GOOS=linux staticcheck ./...
	@out=$$(gopls check -severity=hint *.go) || exit $$?; if [ -n "$$out" ]; then printf '%s\n' "$$out" >&2; exit 1; fi

vuln:
	govulncheck ./...

test:
	@if [ -z "$$BPASS_TEST_AGE_BIN" ] && ! command -v age >/dev/null 2>&1; then echo "note: age not found (TestInteropAgeV140 and TestGoldenCrossToolInterop will skip; set BPASS_TEST_AGE_BIN to run)" >&2; fi
	@if [ -z "$$BPASS_TEST_GOPASS_BIN" ] && ! command -v gopass >/dev/null 2>&1; then echo "note: gopass not found (TestInteropGopass and TestGoldenCrossToolInterop will skip; set BPASS_TEST_GOPASS_BIN to run)" >&2; fi
	@# Exclude scrypt from -race: pure single-goroutine CPU/memory work (~6-8x slower and heavy TSan shadow RSS under -race).
	go test -race -gcflags=golang.org/x/crypto/scrypt=-race=false -timeout 5m ./...

check: fmt ascii mod vet lint vuln test build-check
