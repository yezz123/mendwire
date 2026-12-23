VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X github.com/yezz123/mendwire/internal/cli.version=$(VERSION)
FUZZTIME ?= 30s
# Go shrinks each new input for up to a minute, longer than FUZZTIME, so large
# inputs would leave no time to try others.
FUZZMINIMIZETIME ?= 100x
HADOLINT := hadolint/hadolint:v2.17.0-alpine@sha256:4bddb3dfc0f5183dfd32ddd0d63b4371a472b1845dd967aef63bc2cd7a89a480
IMAGE := ghcr.io/yezz123/mendwire:dev

.DEFAULT_GOAL := help
.PHONY: help build test fuzz lint lint-docker check docker test-docker update clean

help: ## Show this help
	@awk -F ':.*## ' '/^[a-z-]+:.*## / { printf "  %-12s %s\n", $$1, $$2 }' $(MAKEFILE_LIST)

build: ## Build bin/mendwire
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/mendwire ./cmd/mendwire

test: ## Run the tests with the race detector
	go vet ./...
	go test -race ./...

fuzz: ## Fuzz the parsers, each for FUZZTIME
	@go list ./... | while read -r package; do \
		go test -list '^Fuzz' "$$package" | grep '^Fuzz' | while read -r name; do \
			go test -run '^$$' -fuzz "^$$name$$" -fuzztime $(FUZZTIME) -fuzzminimizetime $(FUZZMINIMIZETIME) "$$package" || exit 1; \
		done || exit 1; \
	done

lint: lint-docker ## Run every linter (needs Docker)
	docker buildx bake lint
	go run github.com/rhysd/actionlint/cmd/actionlint@v1.7.12

lint-docker: ## Lint the Dockerfiles (needs Docker)
	docker run --rm -v "$(CURDIR):/src:ro" -w /src $(HADOLINT) hadolint --failure-threshold warning Dockerfile examples/docker/Dockerfile internal/scanner/Dockerfile

check: build ## Let Mendwire check itself
	bin/mendwire check --ignore-unfixed

docker: ## Build the images for this machine
	docker buildx bake --load

# Uses the images from `make docker`.
test-docker: ## Test the check inside a docker build
	./scripts/test-docker.sh $(IMAGE)

update: ## Update the Go modules and the built-in root certificates
	go get -u ./...
	go get golang.org/x/crypto/x509roots/fallback@latest
	go mod tidy

clean: ## Remove build output
	rm -rf bin dist mendwire-results
