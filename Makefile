VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X github.com/yezz123/mendwire/internal/cli.version=$(VERSION)
FUZZTIME ?= 30s
# Go shrinks each new input for up to a minute, longer than FUZZTIME, so large
# inputs would leave no time to try others.
FUZZMINIMIZETIME ?= 100x
HADOLINT := hadolint/hadolint:v2.17.0-alpine@sha256:4bddb3dfc0f5183dfd32ddd0d63b4371a472b1845dd967aef63bc2cd7a89a480
# This image also holds shellcheck, which actionlint runs on the scripts in the
# workflows.
ACTIONLINT := rhysd/actionlint:1.7.12@sha256:b1934ee5f1c509618f2508e6eb47ee0d3520686341fec936f3b79331f9315667
# The same version as in ci.yml and release.yml.
GORELEASER := goreleaser/goreleaser:v2.20.7@sha256:c489b310547c51db587a9dee3650d5129b5a63ba10c11d61b96ec30e7d1b96e6
IMAGE := ghcr.io/yezz123/mendwire:dev
IN_DOCKER := docker run --rm -v "$(CURDIR):/src:ro" -w /src

.DEFAULT_GOAL := help
.PHONY: help build test team team-release test-team dashboard dashboard-release test-dashboard test-memory test-rules fuzz lint lint-go lint-workflows lint-scripts lint-docker check docker test-docker test-fix snapshot public-check release update clean

help: ## Show this help
	@awk -F ':.*## ' '/^[a-z-]+:.*## / { printf "  %-15s %s\n", $$1, $$2 }' $(MAKEFILE_LIST)

build: ## Build bin/mendwire
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/mendwire ./cmd/mendwire

test: ## Run the tests with the race detector
	go vet ./...
	go test -race ./...

team: ## Build bin/mendwire-team, for a team of agents (needs Bun)
	cd team && bun install --frozen-lockfile --ignore-scripts && VERSION="$(VERSION)" bun run build

team-release: ## Build mendwire-team for every system of a release into bin/team (needs Bun)
	cd team && bun install --frozen-lockfile --ignore-scripts && VERSION="$(VERSION)" bun run build --release

test-team: team ## Test the team of agents, alone and together with Mendwire
	cd team && bun run check && bun test
	MENDWIRE_TEAM_PROGRAM="$(CURDIR)/bin/mendwire-team" go test -race -count=1 -run '^TestTheProgram' ./internal/agent

dashboard: ## Build bin/mendwire-dashboard, the page of `mendwire dashboard` (needs Bun)
	cd dashboard && bun install --frozen-lockfile --ignore-scripts && bun run build

dashboard-release: dashboard ## Build the page to where a release takes it from (needs Bun)
	rm -rf internal/dashboard/page
	cp -R bin/mendwire-dashboard internal/dashboard/page

test-dashboard: dashboard-release ## Test the page, alone, behind Mendwire and inside it
	cd dashboard && bun run check && bun test
	MENDWIRE_BUILT_DASHBOARD="$(CURDIR)/bin/mendwire-dashboard" go test -race -count=1 -run '^TestTheBuiltPage' ./internal/dashboard
	go test -tags withpage -race -count=1 -run '^TestTheBuiltPage' ./internal/dashboard

test-memory: team ## Test the memory with a real Postgres (needs Docker and openssl)
	./scripts/test-memory.sh bin/mendwire-team

test-rules: ## Test the search for mistakes and secrets in code with the real tools (needs Docker)
	MENDWIRE_REAL_SCANNERS=1 go test -race -count=1 -run '^TestReal' ./internal/scanner ./internal/cli

fuzz: ## Fuzz the parsers, each for FUZZTIME
	@go list ./... | while read -r package; do \
		go test -list '^Fuzz' "$$package" | grep '^Fuzz' | while read -r name; do \
			go test -run '^$$' -fuzz "^$$name$$" -fuzztime $(FUZZTIME) -fuzzminimizetime $(FUZZMINIMIZETIME) "$$package" || exit 1; \
		done || exit 1; \
	done

lint: lint-go lint-workflows lint-scripts lint-docker ## Run every linter (needs Docker)

lint-go: ## Lint the Go code
	docker buildx bake lint

# This version of actionlint does not know the key cache-mode yet.
lint-workflows: ## Lint our workflows and those of the examples
	$(IN_DOCKER) $(ACTIONLINT) -ignore 'unexpected key "cache-mode"' .github/workflows/*.yml examples/*/.github/workflows/*.yml

lint-scripts: ## Lint the scripts
	$(IN_DOCKER) --entrypoint shellcheck $(ACTIONLINT) install.sh scripts/*.sh setup/*.sh

lint-docker: ## Lint the Dockerfiles
	$(IN_DOCKER) $(HADOLINT) hadolint --failure-threshold warning Dockerfile examples/docker/Dockerfile internal/scanner/Dockerfile internal/scanner/opengrep.Dockerfile

check: build ## Let Mendwire check itself
	bin/mendwire check --ignore-unfixed

docker: ## Build the images for this machine
	docker buildx bake --load

# These use the images from `make docker`.
test-docker: ## Test the check inside a docker build
	./scripts/test-docker.sh $(IMAGE)

test-fix: ## Test mendwire fix with the real npm, uv and Go
	./scripts/test-fix.sh $(IMAGE)-runner

snapshot: team-release dashboard-release ## Build a release into dist, without publishing it (needs Docker and Bun)
	docker run --rm -v "$(CURDIR):/src" -w /src --user "$$(id -u):$$(id -g)" -e HOME=/tmp -e GOPATH=/tmp/go $(GORELEASER) release --snapshot --clean --skip=sign
	./scripts/packages.sh "$$(sed -n 's/.*mendwire_\(.*\)_linux_amd64.tar.gz/\1/p' dist/checksums.txt)" dist/checksums.txt dist/packages

public-check: ## List what to do before this repository becomes public (needs Docker)
	./scripts/public-check.sh

release: ## Check, tag and push a release: make release VERSION=0.2.0
	./scripts/release.sh $(if $(filter command,$(origin VERSION)),"$(VERSION)")

update: ## Update the Go modules and the built-in root certificates
	go get -u ./...
	go get golang.org/x/crypto/x509roots/fallback@latest
	go mod tidy

clean: ## Remove build output
	rm -rf bin dist mendwire-results
