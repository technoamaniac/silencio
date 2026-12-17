.PHONY: build test bench lint vuln fmt run ui docker

VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)

# Markdown is formatted with a pinned prettier via npx, and skipped where npx isn't installed.
PRETTIER = npx --yes prettier@3.3.3
# Formatting covers the files git would commit, so ignored folders such as data/ are never read.
GO_FILES = $$(git ls-files --cached --others --exclude-standard '*.go')
MD_FILES = $$(git ls-files --cached --others --exclude-standard '*.md')
HAVE_NPX := $(shell command -v npx 2>/dev/null)
HAVE_NODE := $(shell command -v node 2>/dev/null)

build:
	go build -trimpath -ldflags "-s -w -X main.version=$(VERSION)" -o bin/silencio ./cmd/silencio

# test also runs the web UI's JavaScript tests with node's built-in runner, where node is installed.
test:
	go test -race ./...
ifdef HAVE_NODE
	node --test 'internal/webui/*.test.mjs'
else
	@echo "node not found, skipping the web UI tests"
endif

# bench runs only the benchmarks, ten times each so benchstat can compare a run before a change with one after; BENCH picks which, as in make bench BENCH=Answer.
BENCH ?= .
COUNT ?= 10
BENCHTIME ?= 1s
bench:
	go test -run '^$$' -bench '$(BENCH)' -benchmem -count $(COUNT) -benchtime $(BENCHTIME) ./...

lint:
	go vet ./...
	go tool staticcheck ./...
	test -z "$$(gofmt -l $(GO_FILES))"
	go mod tidy -diff
ifdef HAVE_NPX
	$(PRETTIER) --check $(MD_FILES)
else
	@echo "npx not found, skipping markdown check"
endif

# vuln reports known vulnerabilities in the modules and standard library the code calls; it downloads the Go vulnerability database.
vuln:
	go tool govulncheck ./...

fmt:
	gofmt -w $(GO_FILES)
ifdef HAVE_NPX
	$(PRETTIER) --write $(MD_FILES)
else
	@echo "npx not found, skipping markdown formatting"
endif

# run uses unprivileged local ports; the real ports 443, 53 and 80 need root or CAP_NET_BIND_SERVICE.
run: build
	SILENCIO_RULESETS=examples/rulesets SILENCIO_LISTEN_HTTPS=127.0.0.1:8443 SILENCIO_LISTEN_DNS=127.0.0.1:15353 \
	SILENCIO_LISTEN_WEB=127.0.0.1:8443 SILENCIO_IPV4=127.0.0.1 ./bin/silencio serve

# ui previews the web UI with fake data, without the Go server; needs node.
ui:
	node internal/webui/mock/server.mjs

# docker builds the image; deploy/compose.yaml runs it.
docker:
	docker build --build-arg VERSION=$(VERSION) -t silencio:$(VERSION) .
