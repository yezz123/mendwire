package fix

import (
	"context"
	"maps"
	"strings"
	"testing"

	"github.com/yezz123/mendwire/internal/model"
)

func TestEditsKeepTheRestOfTheFile(t *testing.T) {
	t.Parallel()
	old, fresh := "sha256:"+strings.Repeat("a", 64), "sha256:"+strings.Repeat("b", 64)
	images := fakeImages{
		"node:26.15.1-alpine": fresh, "node:26.15.1": fresh, "node:26.15.1-slim": fresh, "node:24.5.1": fresh,
		"postgres:13.21": fresh, "postgres:15.13-alpine": fresh, "eclipse-temurin:17.0.11_9": fresh, "nginx:1.29.3": fresh,
		"grafana/grafana:12.0.2-security-01": fresh, "grafana/grafana:12.0.2-security-01-ubuntu": fresh,
	}
	tests := []struct{ name, file, before, after, detail string }{
		{"image tag", "Dockerfile", "FROM node:26.14.0-alpine AS v26.14.0\nRUN echo 26.14.0\n", "FROM node:26.15.1-alpine AS v26.14.0\nRUN echo 26.14.0\n", ""},
		{"tag and digest", "Dockerfile", "FROM docker.io/library/node:26.14.0-slim@" + old + "\n", "FROM docker.io/library/node:26.15.1-slim@" + fresh + "\n", ""},
		{"build argument", "Dockerfile", "ARG NODE=26.14.0\n\nFROM node:${NODE}\n", "ARG NODE=26.15.1\n\nFROM node:${NODE}\n", ""},
		{"build argument with a suffix", "Dockerfile", "ARG NODE=26.14.0\nFROM --platform=linux/amd64 node:${NODE}-bookworm AS build\n", "", "node:26.15.1-bookworm does not exist"},
		{"build argument with the only suffix there is", "Dockerfile", "ARG PG=15.3\nFROM postgres:${PG}-alpine\n", "ARG PG=15.13\nFROM postgres:${PG}-alpine\n", ""},
		{"two arguments in one tag", "Dockerfile", "ARG NODE=26.14.0 ALPINE=\"3.20\"\nFROM node:${NODE}-alpine$ALPINE\n", "", "node:26.15.1-alpine3.20 does not exist"},
		{"argument with an image", "Dockerfile", "ARG BASE=node:26.14.0\nFROM ${BASE}-bookworm\n", "", "node:26.15.1-bookworm does not exist"},
		{"argument that a stage sets again", "Dockerfile", "ARG NODE=26.14.0\nFROM node:${NODE}\nARG NODE=1\nFROM node:${NODE}-bookworm\n", "", "node:26.15.1-bookworm does not exist"},
		{"argument in another argument", "Dockerfile", "ARG NODE=26.14.0\nARG TAG=${NODE}-bookworm\nFROM node:${NODE} AS build\nFROM node:${TAG}\n", "", "node:26.15.1-bookworm does not exist"},
		{"argument only in another argument", "Dockerfile", "ARG NODE=26.14.0\nARG TAG=${NODE}-alpine\nFROM node:${TAG}\n", "ARG NODE=26.15.1\nARG TAG=${NODE}-alpine\nFROM node:${TAG}\n", ""},
		{"argument without a value", "Dockerfile", "ARG NODE=26.14.0\nARG VARIANT\nFROM node:${NODE}-$VARIANT\n", "ARG NODE=26.15.1\nARG VARIANT\nFROM node:${NODE}-$VARIANT\n", ""},
		{"argument that is named again", "Dockerfile", "ARG NODE=26.14.0\nARG NODE\nFROM node:${NODE}-bookworm\n", "", "node:26.15.1-bookworm does not exist"},
		{"argument after the version", "Dockerfile", "ARG VARIANT=alpine\nFROM node:26.14.0-${VARIANT}\n", "ARG VARIANT=alpine\nFROM node:26.15.1-${VARIANT}\n", ""},
		{"argument after the version, and no such image", "Dockerfile", "ARG VARIANT=bookworm\nFROM node:26.14.0-${VARIANT}\n", "", "node:26.15.1-bookworm does not exist"},
		{"argument after the version, and a digest", "Dockerfile", "ARG VARIANT=alpine\nFROM node:26.14.0-${VARIANT}@" + old + "\n", "", "pinned by digest"},
		{"argument after a byte order mark", "Dockerfile", "\ufeffARG NODE=26.14.0\nFROM node:${NODE}-bookworm\n", "", "node:26.15.1-bookworm does not exist"},
		{"argument on a line with a space at its end", "Dockerfile", "ARG NODE=26.14.0\nFROM \\ \n  node:${NODE}-bookworm\n", "", "node:26.15.1-bookworm does not exist"},
		{"argument on a continued line", "Dockerfile", "arg NODE=26.14.0\r\nfrom \\\r\n  node:${NODE}-bookworm\r\n", "", "node:26.15.1-bookworm does not exist"},
		{"argument in a comment", "Dockerfile", "ARG NODE=26.14.0\nFROM node:${NODE}\n# The old image: node:${NODE}-bookworm\n", "ARG NODE=26.15.1\nFROM node:${NODE}\n# The old image: node:${NODE}-bookworm\n", ""},
		{"argument in a text", "Dockerfile", "ARG NODE=26.14.0\nFROM node:${NODE}\nLABEL was=\"built from node:${NODE}-bookworm\"\n", "ARG NODE=26.15.1\nFROM node:${NODE}\nLABEL was=\"built from node:${NODE}-bookworm\"\n", ""},
		{"argument of a private image too", "Dockerfile", "ARG VERSION=26.14.0\nFROM registry.example.com/app:${VERSION}-bookworm\nFROM node:${VERSION}\n", "ARG VERSION=26.15.1\nFROM registry.example.com/app:${VERSION}-bookworm\nFROM node:${VERSION}\n", ""},
		{"argument of another image with the same program", "Dockerfile", "ARG NGINX=1.29.0\nFROM nginxinc/nginx-unprivileged:${NGINX}-alpine\n", "", "nginxinc/nginx-unprivileged:1.29.3-alpine does not exist"},
		{"argument with a variant that a stage takes over", "Dockerfile", "ARG NODE_VERSION=26.14.0-alpine\nFROM node:${NODE_VERSION}\nARG NODE_VERSION\n", "ARG NODE_VERSION=26.15.1-alpine\nFROM node:${NODE_VERSION}\nARG NODE_VERSION\n", ""},
		{"private image on the same line", "Dockerfile", "FROM alpine:3.22\nRUN --mount=from=registry.example.com/app:26.14.0,target=/a --mount=from=node:26.14.0-slim,target=/b true\n", "FROM alpine:3.22\nRUN --mount=from=registry.example.com/app:26.14.0,target=/a --mount=from=node:26.15.1-slim,target=/b true\n", ""},
		{"private image on the line before", "Dockerfile", "FROM alpine:3.22\nRUN --mount=from=registry.example.com/app:26.14.0,target=/a \\\n  # was node:26.14.0\n\n  --mount=from=node:26.14.0-slim,target=/b true\n", "FROM alpine:3.22\nRUN --mount=from=registry.example.com/app:26.14.0,target=/a \\\n  # was node:26.14.0\n\n  --mount=from=node:26.15.1-slim,target=/b true\n", ""},
		{"private image in the instruction before", "Dockerfile", "ARG APP=registry.example.com/app:26.14.0\nARG NODE=26.14.0\nFROM node:${NODE}\n", "ARG APP=registry.example.com/app:26.14.0\nARG NODE=26.15.1\nFROM node:${NODE}\n", ""},
		{"comment with the version inside an instruction", "Dockerfile", "ARG \\\n  # TAG=26.14.0\n  TAG=26.14.0\nFROM node:${TAG}\n", "ARG \\\n  # TAG=26.14.0\n  TAG=26.15.1\nFROM node:${TAG}\n", ""},
		{"image and variable in one instruction", "Dockerfile", "ARG NODE=26.14.0 \\\n  APP=26.14.0 \\\n  # NODE=26.14.0\n  BASE=node:26.14.0-slim\nFROM node:${NODE}\nFROM ${BASE}\n", "ARG NODE=26.15.1 \\\n  APP=26.14.0 \\\n  # NODE=26.14.0\n  BASE=node:26.15.1-slim\nFROM node:${NODE}\nFROM ${BASE}\n", ""},
		{"two images in one instruction", "Dockerfile", "FROM alpine:3.22\nRUN --mount=from=node:26.14.0,target=/a --mount=from=node:26.14.0-slim@" + old + ",target=/b true\n", "FROM alpine:3.22\nRUN --mount=from=node:26.15.1,target=/a --mount=from=node:26.15.1-slim@" + fresh + ",target=/b true\n", ""},
		{"two images in one line, and a longer version", "Dockerfile", "FROM alpine:3.22\nRUN --mount=from=postgres:15.3-alpine,target=/a --mount=from=docker.io/postgres:15.3-alpine,target=/b true\n", "FROM alpine:3.22\nRUN --mount=from=postgres:15.13-alpine,target=/a --mount=from=docker.io/postgres:15.13-alpine,target=/b true\n", ""},
		{"registry in a variable without braces, tag and digest", "Dockerfile", "ARG REGISTRY\nFROM $REGISTRY/node:26.14.0-slim@" + old + "\n", "ARG REGISTRY\nFROM $REGISTRY/node:26.15.1-slim@" + fresh + "\n", ""},
		{"registry in a variable without braces, and a private image", "Dockerfile", "ARG REGISTRY\nRUN --mount=from=$REGISTRY/app:26.14.0,target=/a --mount=from=$REGISTRY/node:26.14.0-slim,target=/b true\n", "ARG REGISTRY\nRUN --mount=from=$REGISTRY/app:26.14.0,target=/a --mount=from=$REGISTRY/node:26.15.1-slim,target=/b true\n", ""},
		{"version in front of the image", "compose.yml", "services:\n  web: {container_name: web-26.14.0, image: node:26.14.0-alpine}\n", "services:\n  web: {container_name: web-26.14.0, image: node:26.15.1-alpine}\n", ""},
		{"environment variable", "Dockerfile", "FROM alpine:3.22\nENV NODE_VERSION 26.14.0\n", "FROM alpine:3.22\nENV NODE_VERSION 26.15.1\n", ""},
		{"variables with the same version", "Dockerfile", "FROM alpine:3.22\nENV APP_VERSION=26.14.0 NODE_VERSION=\"26.14.0\"\n", "FROM alpine:3.22\nENV APP_VERSION=26.14.0 NODE_VERSION=\"26.15.1\"\n", ""},
		{"variables with the same version on several lines", "Dockerfile", "ARG APP=26.14.0 \\\n  NODE=26.14.0\nFROM node:${NODE}\n", "ARG APP=26.14.0 \\\n  NODE=26.15.1\nFROM node:${NODE}\n", ""},
		{"variables with the same version, and no name helps", "Dockerfile", "ARG APP=26.14.0 BASE=26.14.0\nFROM node:${BASE}\n", "", "several variables there have version 26.14.0"},
		{"variables with the same version and end of the name", "Dockerfile", "FROM alpine:3.22\nENV OLD_NODE_VERSION=26.14.0 NODE_VERSION=26.14.0 A=1\n", "FROM alpine:3.22\nENV OLD_NODE_VERSION=26.14.0 NODE_VERSION=26.15.1 A=1\n", ""},
		{"variables with the same version, and two names fit", "Dockerfile", "FROM alpine:3.22\nENV NODE_TYPES=26.14.0 NODE_VERSION=26.14.0\n", "", "several variables there have version 26.14.0"},
		{"version that is also in an address", "Dockerfile", "FROM alpine:3.22\nENV NODE_VERSION=26.14.0 URL=https://example.test/v26.14.0/node\n", "FROM alpine:3.22\nENV NODE_VERSION=26.15.1 URL=https://example.test/v26.14.0/node\n", ""},
		{"environment variable without an image", "Dockerfile", "FROM alpine:3.22\nENV REDIS_VERSION 8.0.1\n", "", "redis:8.2.1 does not exist yet"},
		{"continued line", "Dockerfile", "FROM \\\n  node:26.14.0-alpine\n", "FROM \\\n  node:26.15.1-alpine\n", ""},
		{"digest that is newer than its tag", "Dockerfile", "FROM node:26.14.0@" + fresh + "\n", "FROM node:26.15.1@" + fresh + "\n", ""},
		{"argument next to a digest", "Dockerfile", "ARG NODE=26.14.0\nFROM node:${NODE}@" + old + "\n", "", "pinned by digest"},
		{"registry in an argument, tag and digest", "Dockerfile", "ARG REGISTRY=docker.io/library\nFROM ${REGISTRY}/node:26.14.0-slim@" + old + "\n", "ARG REGISTRY=docker.io/library\nFROM ${REGISTRY}/node:26.15.1-slim@" + fresh + "\n", ""},
		{"registry that only the build knows", "Dockerfile", "ARG REGISTRY\nFROM ${REGISTRY}/node:26.14.0-slim\n", "ARG REGISTRY\nFROM ${REGISTRY}/node:26.15.1-slim\n", ""},
		{"registry that only the build knows, and no such image", "Dockerfile", "ARG REGISTRY\nFROM ${REGISTRY}/node:26.14.0-bookworm\n", "", "node:26.15.1-bookworm does not exist"},
		{"registry that only the build knows, and a digest", "Dockerfile", "ARG REGISTRY\nARG NODE=26.14.0\nFROM ${REGISTRY}/node:${NODE}@" + old + "\n", "", "pinned by digest"},
		{"argument with a digest that can be empty", "Dockerfile", "ARG DIGEST=" + old + "\nFROM node:26.14.0${DIGEST:+@$DIGEST}\n", "", "pinned by digest"},
		{"argument with a digest that is empty", "Dockerfile", "ARG DIGEST=\nFROM node:26.14.0${DIGEST:+@$DIGEST}\n", "ARG DIGEST=\nFROM node:26.15.1${DIGEST:+@$DIGEST}\n", ""},
		{"image in an argument next to a digest", "Dockerfile", "ARG BASE=node:26.14.0-alpine\nFROM ${BASE}@" + old + "\n", "", "pinned by digest"},
		{"argument and a digest of another image", "Dockerfile", "ARG NODE=26.14.0\nFROM --platform=$BUILDPLATFORM golang:1.27.5@" + old + " AS build\nFROM node:${NODE}\n", "ARG NODE=26.15.1\nFROM --platform=$BUILDPLATFORM golang:1.27.5@" + old + " AS build\nFROM node:${NODE}\n", ""},
		{"argument and a digest of another argument", "Dockerfile", "ARG NODE=26.14.0\nARG ALPINE=3.22\nFROM alpine:${ALPINE}@" + old + "\nFROM node:${NODE}\n", "ARG NODE=26.15.1\nARG ALPINE=3.22\nFROM alpine:${ALPINE}@" + old + "\nFROM node:${NODE}\n", ""},
		{"missing image", "Dockerfile", "FROM node:26.14.0-bookworm\n", "", "node:26.15.1-bookworm does not exist"},
		{"compose", "compose.yml", "services:\n  web:\n    image: \"node:26.14.0-alpine\"\n", "services:\n  web:\n    image: \"node:26.15.1-alpine\"\n", ""},
		{"compose with a default", "compose.yml", "services:\n  web:\n    image: \"node:${NODE:-26.14.0}-alpine\"\n", "services:\n  web:\n    image: \"node:${NODE:-26.15.1}-alpine\"\n", ""},
		{"compose with a default and a suffix", "compose.yml", "services:\n  web: {image: \"node:${NODE:-26.14.0}-bookworm\", restart: always}\n", "", "node:26.15.1-bookworm does not exist"},
		{"compose with windows line endings", "compose.yml", "# ours\r\nservices:\r\n  web:\r\n    image: node:26.14.0-alpine\r\n", "# ours\r\nservices:\r\n  web:\r\n    image: node:26.15.1-alpine\r\n", ""},
		{"fix behind a plus sign", "Dockerfile", "ARG GRAFANA=12.0.1\nFROM grafana/grafana:12.0.1-ubuntu\nFROM grafana/grafana:${GRAFANA}\n", "ARG GRAFANA=12.0.2-security-01\nFROM grafana/grafana:12.0.2-security-01-ubuntu\nFROM grafana/grafana:${GRAFANA}\n", ""},
		{"build number", "Dockerfile", "FROM eclipse-temurin:21.0.5_11-jre\n", "", "eclipse-temurin:21.0.9_11-jre has the build number of the old version"},
		{"build number that fits by chance", "Dockerfile", "FROM eclipse-temurin:17.0.9_9\n", "FROM eclipse-temurin:17.0.11_9\n", ""},
		{"nvmrc without a final newline", ".nvmrc", "v26.14.0", "v26.15.1", ""},
		{"windows line endings", ".tool-versions", "nodejs 26.14.0\r\nterraform 1.0\r\n", "nodejs 26.15.1\r\nterraform 1.0\r\n", ""},
		{"two stages", "Dockerfile", "FROM node:26.14.0 AS build\nRUN make\nFROM node:26.14.0-slim\n", "FROM node:26.15.1 AS build\nRUN make\nFROM node:26.15.1-slim\n", ""},
		{"two stages with one argument", "Dockerfile", "ARG NODE=26.14.0\nFROM node:${NODE} AS build\nFROM node:${NODE}-slim\n", "ARG NODE=26.15.1\nFROM node:${NODE} AS build\nFROM node:${NODE}-slim\n", ""},
		{"another image that stays", "Dockerfile", "FROM node:26.14.0\nFROM node:26.20.0-gone\n", "FROM node:26.15.1\nFROM node:26.20.0-gone\n", ""},
		{"compose with the version in a comment", "compose.yml", "services:\n  web:\n    image: node:26.14.0-alpine # was node:26.14.0\n", "services:\n  web:\n    image: node:26.15.1-alpine # was node:26.14.0\n", ""},
		{"two services", "compose.yml", "services:\n  a:\n    image: node:26.14.0\n  b:\n    image: node:26.14.0\n", "services:\n  a:\n    image: node:26.15.1\n  b:\n    image: node:26.15.1\n", ""},
		{"two release lines", "compose.yml", "services:\n  old:\n    image: postgres:13.10\n  new:\n    image: postgres:15.3-alpine\n", "services:\n  old:\n    image: postgres:13.21\n  new:\n    image: postgres:15.13-alpine\n", ""},
		{"two release lines in stages", "Dockerfile", "FROM node:26.14.0 AS build\nFROM node:24.1.0\n", "FROM node:26.15.1 AS build\nFROM node:24.5.1\n", ""},
		{"two release lines on one line", ".tool-versions", "nodejs 26.14.0 24.1.0 system\n", "nodejs 26.15.1 24.5.1 system\n", ""},
		{"requirement for two systems", "requirements.txt", "requests==2.31.0 ; os_name == 'nt'\nrequests==2.31.0 ; os_name != 'nt'\n", "requests==2.33.0 ; os_name == 'nt'\nrequests==2.33.0 ; os_name != 'nt'\n", ""},
		{"requirement", "requirements.txt", "requests[socks]==2.31.0 ; python_version > '3' # keep\n", "requests[socks]==2.33.0 ; python_version > '3' # keep\n", ""},
		{"requirement with its version in the name", "requirements.txt", "python3-openid==3\n", "python3-openid==3.2.0\n", ""},
		{"requirement with its version on the next line", "requirements.txt", "requests \\\n  ==2.31.0\n", "requests \\\n  ==2.33.0\n", ""},
		{"requirement above another with its version", "requirements.txt", "requests \\\r\n  ==2.31.0\r\nflask==2.31.0\r\n", "requests \\\r\n  ==2.33.0\r\nflask==2.31.0\r\n", ""},
		{"requirement with its marker on the next line", "requirements.txt", "Requests==2.31.0 \\\n  ; python_version > '3'\n", "Requests==2.33.0 \\\n  ; python_version > '3'\n", ""},
		{"requirement after another in the same line", "requirements.txt", "flask==2.31.0\rrequests==2.31.0\r", "", "version 2.31.0 was not found there"},
		{"requirement with a hash", "requirements.txt", "requests==2.31.0 --hash=sha256:aa\n", "", "pinned by hash"},
		{"comment about hashes", "requirements.txt", "requests==2.31.0 # no --hash=sha256:aa\n", "requests==2.33.0 # no --hash=sha256:aa\n", ""},
		{"requirement with a hash on the next line", "requirements.txt", "requests==2.31.0 \\\n  --hash=sha256:aa\n", "", "pinned by hash"},
		{"requirement with an address", "requirements.txt", "requests @ https://example.com/requests-2.31.0-py3-none-any.whl\n", "", "a person has to find that of the new version"},
		{"requirement with an address above another with its version", "requirements.txt", "requests @ https://example.com/requests-2.31.0.tar.gz\ntypes-requests==2.31.0\n", "", "a person has to find that of the new version"},
		{"requirement with an address and its version again", "requirements.txt", "requests @ https://example.com/requests-2.31.0.tar.gz ; platform_release == '2.31.0'\n", "", "a person has to find that of the new version"},
		{"requirement with an address on the next line", "requirements.txt", "requests @ \\\n  https://example.com/requests-2.31.0.tar.gz\n", "", "a person has to find that of the new version"},
		{"requirement after a byte order mark", "requirements.txt", "\ufeffrequests==2.31.0\r\n", "\ufeffrequests==2.33.0\r\n", ""},
		{"requirement in UTF-16", "requirements.txt", "\xff\xfer\x00e\x00q\x00u\x00e\x00s\x00t\x00s\x00=\x00=\x002\x00.\x003\x001\x00.\x000\x00\n\x00", "", "save it as UTF-8 first"},
		{"requirement in UTF-16, the other way around", "requirements.txt", "\xfe\xff\x00r\x00e\x00q\x00u\x00e\x00s\x00t\x00s\x00=\x00=\x002\x00.\x003\x001\x00.\x000\x00\n", "", "save it as UTF-8 first"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			write(t, dir, tt.file, tt.before)
			fixer := &Fixer{Runner: &fakeTools{}, Images: images, Scan: vulnerable(map[string]string{"node": "24.5.1 26.15.1", "postgresql": "13.21 15.13", "java": "17.0.11 21.0.9", "nginx": "1.29.3", "redis": "8.2.1", "grafana": "12.0.2+security-01", "requests": "2.33.0", "python3-openid": "3.2.0"})}
			outcome := apply(t, fixer, dir)
			if tt.detail != "" {
				if outcome.Status != StatusFailed || !strings.Contains(outcome.Detail, tt.detail) || read(t, dir, tt.file) != tt.before {
					t.Errorf("outcome = %+v, file = %q", outcome, read(t, dir, tt.file))
				}
				return
			}
			if got := read(t, dir, tt.file); got != tt.after || outcome.Status != StatusFixed {
				t.Errorf("status %s %s, file:\n%q\nwant\n%q", outcome.Status, outcome.Detail, got, tt.after)
			}
		})
	}
}

// Each system can get the package from another place, as with PyTorch.
func TestAnAddressDoesNotStopTheOtherPlaces(t *testing.T) {
	t.Parallel()
	for name, address := range map[string]string{
		"an address":              "torch @ https://example.com/torch-2.1.0%2Bcu118-cp310-cp310-linux_x86_64.whl ; sys_platform == 'linux'\n",
		"an address on two lines": "torch @ https://example.com/\\\r\ntorch-2.1.0%2Bcu118-cp310-cp310-linux_x86_64.whl # not ==2.1.0\r\n",
		"a file in a folder":      "./wheels/torch-2.1.1-cp310-cp310-linux_x86_64.whl ; sys_platform == 'linux'\n",
		"after a byte order mark": "\ufefftorch @ https://example.com/torch-2.1.1-cp310-cp310-linux_x86_64.whl ; sys_platform == 'linux'\n",
	} {
		dir := t.TempDir()
		write(t, dir, "requirements.txt", address+"torch==2.1.0 ; sys_platform != 'linux'\n")
		outcome := apply(t, &Fixer{Runner: &fakeTools{}, Scan: vulnerable(map[string]string{"torch": "2.6.0"})}, dir)
		want := address + "torch==2.6.0 ; sys_platform != 'linux'\n"
		if got := read(t, dir, "requirements.txt"); got != want || outcome.Status != StatusPartial || !strings.HasPrefix(outcome.Detail, "requirements.txt:1: the requirement names a file") {
			t.Errorf("%s: status %s %s, file = %q", name, outcome.Status, outcome.Detail, got)
		}
	}
}

// Trivy also finds packages where the inventory does not look, and then the line
// can be missing. Another package there can have the same version.
func TestAnEditNeedsTheLine(t *testing.T) {
	t.Parallel()
	const text = "flask==2.31.0\n"
	for _, line := range []int{0, 3} {
		dir := t.TempDir()
		write(t, dir, "requirements.txt", text)
		requests := model.Component{Ecosystem: model.EcosystemPyPI, Name: "requests", Version: "2.31.0", Path: "requirements.txt", Line: line}
		err := new(Fixer).edit(context.Background(), request{root: dir, file: "requirements.txt", name: "requests", changes: []change{{requests, "2.33.0"}}})
		if err == nil || !strings.Contains(err.Error(), "nothing says where version 2.31.0 stands") || read(t, dir, "requirements.txt") != text {
			t.Errorf("line %d: %v, file = %q", line, err, read(t, dir, "requirements.txt"))
		}
	}
}

// lookups counts how often somebody asks for each image.
type lookups map[string]int

func (l lookups) Digest(_ context.Context, image, tag string) (string, bool, error) {
	l[image+":"+tag]++
	return "", true, nil
}

func TestEachImageIsLookedUpOnce(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		text string
		want lookups
	}{
		"images":    {"FROM node:26.14.0 AS a\nFROM node:26.14.0\nENV NODE_VERSION 26.14.0\nFROM node:26.14.0-slim\n", lookups{"node:26.15.1": 1, "node:26.15.1-slim": 1}},
		"variables": {"FROM alpine:3\nENV NODE_VERSION 26.14.0\nFROM alpine:3\nENV NODE_VERSION=26.14.0\n", lookups{"node:26.15.1": 1}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir, asked := t.TempDir(), lookups{}
			write(t, dir, "Dockerfile", tt.text)
			outcome := apply(t, &Fixer{Runner: &fakeTools{}, Images: asked, Scan: vulnerable(map[string]string{"node": "26.15.1"})}, dir)
			if outcome.Status != StatusFixed || !maps.Equal(asked, tt.want) {
				t.Errorf("status %s %s, lookups %v, want %v", outcome.Status, outcome.Detail, asked, tt.want)
			}
		})
	}
}

func TestReplaceVersion(t *testing.T) {
	t.Parallel()
	for text, want := range map[string]string{
		"node:1.2-alpine": "node:9.9-alpine", "1.2.3 11.2 1.2": "1.2.3 11.2 9.9", "v1.2": "v9.9", "3.1.2": "", "1.2.x": "9.9.x", "1.20": "",
	} {
		got, ok := replaceVersion(text, "1.2", "9.9")
		if ok != (want != "") || ok && got != want {
			t.Errorf("replaceVersion(%q) = %q, %v, want %q", text, got, ok, want)
		}
	}
}
