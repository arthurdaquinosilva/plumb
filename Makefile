BINARY  := plumb
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)
PREFIX  ?= /usr/local
MANDIR  ?= $(PREFIX)/share/man/man1
FUZZTIME ?= 30s

.PHONY: build run demo check test race fuzz lint lab live frames screenshots dist formula tap install uninstall clean

build:
	go build -trimpath -ldflags "$(LDFLAGS)" -o bin/$(BINARY) ./cmd/plumb

run: build
	./bin/$(BINARY)

demo: build ## the UI with made-up targets: nothing is sent
	./bin/$(BINARY) --demo

check: ## gofmt + vet (macOS and Linux) + tests
	@test -z "$$(gofmt -l .)" || (echo "gofmt needed:"; gofmt -l .; exit 1)
	GOOS=linux go vet ./...
	GOOS=darwin go vet ./...
	go test ./...

test:
	go test ./...

race: ## tests with the race detector
	go test -race ./...

lint: ## staticcheck, and the man page
	staticcheck ./...
	mandoc -T lint -W warning docs/plumb.1

fuzz: ## run every fuzz target for FUZZTIME each (default 30s)
	@for pkg in $$(go list ./...); do \
		for t in $$(go test -list '^Fuzz' $$pkg | grep '^Fuzz'); do \
			echo "== $$pkg $$t"; go test $$pkg -run '^$$' -fuzz "^$$t\$$" -fuzztime $(FUZZTIME) -fuzzminimizetime 2s || exit 1; \
		done; \
	done

# The lab is a small internet in one container (scripts/lab/lab.sh): routers
# as network namespaces, with delay, loss, filters and a narrow link. It
# needs a privileged container, named plumb-lab. With colima, only folders
# under your home are visible to it.
lab: ## probe tests against the lab's broken networks, on Linux, as nobody
	@mkdir -p bin/lab
	GOOS=linux CGO_ENABLED=0 go test -c -o bin/lab/probe.test ./internal/probe
	docker build -q -t plumb-lab scripts/lab >/dev/null
	docker run --rm --name plumb-lab --privileged -v "$(CURDIR)/bin/lab":/t:ro plumb-lab > bin/lab/out.txt 2>&1; \
		grep -E "^==|^--- |^(ok|FAIL)|not as expected" bin/lab/out.txt; \
		! grep -qE "^--- FAIL|not as expected" bin/lab/out.txt

live: ## a few checks against a real, well-known address: run by hand, gently
	PLUMB_LIVE=example.com go test ./internal/dns ./internal/probe -run Real -count=1 -v

screenshots: ## write docs/*.svg from the demo
	@mkdir -p docs
	PLUMB_SCREENSHOTS=$(CURDIR)/docs go test ./internal/ui -run TestScreenshots -count=1
	@ls docs/*.svg

frames: ## print every screen, in mono, at three sizes (from the demo)
	TUIKIT_DUMP=1 go test ./internal/ui -run TestDumpFrames -count=1 -v | grep -v '^\(=== \|--- \|PASS\|ok \)'

dist: ## release binaries: static Linux and macOS, amd64 and arm64, with their checksums
	rm -rf dist && mkdir -p dist
	@for os in linux darwin; do for arch in amd64 arm64; do \
		echo "dist/$(BINARY)-$$os-$$arch"; \
		GOOS=$$os GOARCH=$$arch CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/$(BINARY)-$$os-$$arch ./cmd/plumb || exit 1; \
	done; done
	cd dist && shasum -a 256 $(BINARY)-* > SHA256SUMS
	@ls -lh dist

formula: ## print the Homebrew formula for VERSION (make dist first, with the tag checked out)
	@./scripts/formula.sh $(VERSION)

tap: ## point the Homebrew formula at VERSION, once its release is published (with the tag checked out)
	./scripts/tap.sh $(VERSION)

# install never builds as root: under sudo, go may not be on the PATH,
# and the module cache would end up owned by root. Build with make first,
# as yourself.
install: ## install the binary and man page under $(PREFIX): make, then sudo make install
	@if [ "$$(id -u)" != 0 ]; then $(MAKE) --no-print-directory build; \
	elif [ ! -x bin/$(BINARY) ]; then \
		echo "bin/$(BINARY) is not built: run make first, as yourself (not with sudo), then sudo make install"; exit 1; \
	fi
	install -d $(PREFIX)/bin $(MANDIR)
	install -m 0755 bin/$(BINARY) $(PREFIX)/bin/$(BINARY)
	install -m 0644 docs/plumb.1 $(MANDIR)/plumb.1

uninstall:
	rm -f $(PREFIX)/bin/$(BINARY) $(MANDIR)/plumb.1

clean:
	rm -rf bin dist
