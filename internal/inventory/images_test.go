package inventory

import (
	"slices"
	"strings"
	"testing"
)

// An update looks up whether the image of the new version exists.
func TestEveryVersionVariableHasAnImage(t *testing.T) {
	t.Parallel()
	for name, runtime := range versionVariables {
		if OfficialImage(runtime) == "" {
			t.Errorf("no image for %s", name)
		}
	}
}

func TestImageName(t *testing.T) {
	t.Parallel()
	for reference, want := range map[string]string{
		"node":                                  "node",
		"library/node":                          "node",
		"docker.io/library/node":                "node",
		"docker.io/node":                        "node",
		"index.docker.io/library/node":          "node",
		"index.docker.io/node":                  "node",
		"registry-1.docker.io/library/node":     "node",
		"registry.docker.com/library/node":      "node",
		"public.ecr.aws/docker/library/node":    "node",
		"registry.hub.docker.com/library/node":  "node",
		"registry.hub.docker.com/valkey/valkey": "valkey/valkey",
		"mirror.gcr.io/library/node":            "node",
		"mirror.gcr.io/valkey/valkey":           "valkey/valkey",
		"docker.io/valkey/valkey":               "valkey/valkey",
		"ghcr.io/library/node":                  "ghcr.io/library/node",
		"acme/library/node":                     "acme/library/node",
	} {
		if got := ImageName(reference); got != want {
			t.Errorf("ImageName(%q) = %q, want %q", reference, got, want)
		}
	}
}

func TestImagesIn(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("a", 600)
	tests := []struct {
		name, file, text string
		want             []string
	}{
		{"every instruction", "Dockerfile", "FROM node:26-alpine AS build\nCOPY --from=nginx:1.29 /a /b\nRUN --mount=type=bind,from=golang:1.27 go version\nFROM build\n", []string{"node:26-alpine", "nginx:1.29", "golang:1.27"}},
		{"arguments", "Dockerfile", "ARG NODE=26\nARG TAG=${NODE:-24}-alpine\nFROM docker.io/library/node:$TAG@sha256:aa\n", []string{"docker.io/library/node:26-alpine@sha256:aa"}},
		{"an argument that is named again", "Dockerfile", "ARG NODE=26\nARG NODE\nFROM node:${NODE}-alpine\n", []string{"node:26-alpine"}},
		{"an argument that a stage sets again", "Dockerfile", "ARG NODE=26\nFROM node:${NODE}\nARG NODE=1\nFROM node:${NODE}-slim\n", []string{"node:26", "node:26-slim"}},
		{"an empty argument", "Dockerfile", "ARG VARIANT=\nFROM node:26$VARIANT\n", []string{"node:26"}},
		{"an argument without a value", "Dockerfile", "ARG VARIANT\nFROM node:26$VARIANT\nFROM node:26${VARIANT:--slim}\nFROM node:26${VARIANT:-$OTHER}\n", []string{"node:26-slim"}},
		{"an argument that is changed", "Dockerfile", "ARG VARIANT=slim\nFROM node:26${VARIANT:+-$VARIANT}\nFROM node:26-${VARIANT#x}\nFROM ${VARIANT#x}/node:26\nFROM node:26-$VARIANT\n", []string{"node:26-slim", "node:26-slim"}},
		{"an argument that is only added when it has a value", "Dockerfile", "ARG EMPTY=\nARG DIGEST=sha256:aa\nARG GONE\nFROM node:26${EMPTY:+-$EMPTY}\nFROM node:26${DIGEST:+@$DIGEST}\nFROM node:26${GONE:+-$GONE}\n", []string{"node:26", "node:26@sha256:aa"}},
		{"arguments inside each other", "Dockerfile", "FROM node:${A:-${B:-26}}\nFROM node:26${A:-${B:-${C:--slim}}}\n", []string{"node:26"}},
		{"an argument of one without a value", "Dockerfile", "ARG VARIANT\nARG SUFFIX=$VARIANT\nARG TAG=26$VARIANT\nARG BASE=node:26$VARIANT\nFROM node:26$SUFFIX\nFROM node:$TAG\nFROM node:${TAG}-slim\nFROM ${BASE}-slim\n", nil},
		{"an argument of a stage", "Dockerfile", "FROM alpine:3 AS a\nARG NODE=26\nFROM node:$NODE\n", []string{"alpine:3"}},
		{"values that are too long", "Dockerfile", "ARG A=" + long + "\nARG B=$A$A\nARG C=" + long + long + "\nFROM node:$A$A\nFROM node:26$B\nFROM node:26$C\nFROM node:26\n", []string{"node:26"}},
		{"a registry that only the build knows", "Dockerfile", "ARG REGISTRY SLASH=/\nARG HUB=$REGISTRY$SLASH\nFROM $REGISTRY/node:26\nFROM ${REGISTRY}node:26-slim\nFROM ${HUB}node:26-alpine\nFROM $REGISTRY/node:26$VARIANT\nFROM $REGISTRY/$IMAGE:26\nFROM $REGISTRY/\n", []string{"node:26", "node:26-slim", "node:26-alpine"}},
		{"no image", "Dockerfile", "ARG BASE=\nFROM $BASE\n", nil},
		{"comments and texts", "Dockerfile", "# FROM node:24\nFROM node:26\nLABEL was=\"FROM node:22\"\nRUN cat <<EOF\nFROM node:20\nEOF\n", []string{"node:26"}},
		{"a byte order mark", "Dockerfile", "\ufeffARG NODE=26\r\nFROM node:${NODE}-slim\r\n", []string{"node:26-slim"}},
		{"a file that Docker refuses", "Dockerfile", "FROM node:26\nFROM\n", nil},
		{"Compose", "deploy/compose.yaml", "services:\n  web:\n    image: node:${NODE:-26}-alpine\n", []string{"node:26-alpine"}},
		{"Compose without a value", "compose.yaml", "services:\n  web:\n    image: node:${NODE}\n  api:\n    build: .\n", nil},
		{"a broken Compose file", "compose.yaml", "services: [web\n", nil},
		{"another file", "deploy.yaml", "image: node:26\n", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := ImagesIn(tt.file, []byte(tt.text)); !slices.Equal(got, tt.want) {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func FuzzImagesIn(f *testing.F) {
	f.Add(false, "ARG NODE=26 A='x'\nFROM --platform=$A node:${NODE}-alpine AS a\nFROM \\\n \"node:${X:-1}\"\n")
	f.Add(true, "services:\n  web: {image: \"${A:-${B:-1}}\"}\n  api:\n    image: node:$\n")
	f.Fuzz(func(t *testing.T, compose bool, text string) {
		file := "Dockerfile"
		if compose {
			file = "compose.yaml"
		}
		for _, image := range ImagesIn(file, []byte(text)) {
			if image == "" || len(image) > maxExpanded {
				t.Errorf("image = %q", image)
			}
		}
	})
}
