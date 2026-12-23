# syntax=docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183

# Targets:
#   mendwire  the command alone, for `mendwire check` and docker builds (default)
#   runner    the command with git and package managers, for `mendwire fix` and `run`
#   lint, test  the checks CI runs

FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine3.25@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS source
WORKDIR /src
ENV CGO_ENABLED=0 GOTOOLCHAIN=local GOFLAGS=-mod=readonly
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY cmd ./cmd
COPY internal ./internal
COPY skills ./skills

FROM source AS test
# Alpine deletes old package versions, so pinning them would break the build.
# hadolint ignore=DL3018
RUN apk add --no-cache git
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    go vet ./... && go test ./...

FROM golangci/golangci-lint:v2.16.0-alpine@sha256:6f57a3cf4ec1cfcfc6d7f17eaf42b139372d760baa4b4ef11323d72d0be28ad5 AS lint
WORKDIR /src
COPY --from=source /src ./
COPY .golangci.yml ./
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache \
    golangci-lint run

# Go compiles for every platform from the build machine's own, so no emulation
# is needed.
FROM source AS build
ARG TARGETOS TARGETARCH VERSION=dev
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath \
      -ldflags "-s -w -X github.com/yezz123/mendwire/internal/cli.version=$VERSION" \
      -o /out/mendwire ./cmd/mendwire

FROM ghcr.io/astral-sh/uv:0.14.0@sha256:63f073253f2826c7776cfd6072c08003422c4ada0ed87c7edc734ad2358f2c7f AS uv

# Everything `mendwire fix` needs for npm, uv, Go and Docker projects. Projects
# with other tools can start from this image and add them.
FROM node:26-alpine@sha256:5f34ae846dc28d3666d2929d94301a3cf79ca946c36f467525ee869dfb171e33 AS runner
# The base image can be older than the newest security updates.
# hadolint ignore=DL3017,DL3018
RUN apk upgrade --no-cache \
    && apk add --no-cache bash git python3
COPY --from=golang:1.27.5-alpine3.25@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa /usr/local/go /usr/local/go
COPY --from=uv /uv /usr/local/bin/uv
COPY --from=build /out/mendwire /usr/local/bin/mendwire
ENV PATH=/usr/local/go/bin:$PATH
USER node
WORKDIR /work
ENTRYPOINT ["mendwire"]

FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5 AS mendwire
COPY --from=build /out/mendwire /mendwire
WORKDIR /work
ENTRYPOINT ["/mendwire"]
CMD ["check"]
