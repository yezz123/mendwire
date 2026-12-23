package inventory

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

func TestParseDockerfile(t *testing.T) {
	t.Parallel()
	var doubled strings.Builder // filled in, the last one would need all memory
	doubled.WriteString("ARG A0=-alpine\n")
	for i := range 63 {
		fmt.Fprintf(&doubled, "ARG A%d=$A%d$A%d\n", i+1, i, i)
	}
	tests := []struct {
		name, text string
		want       []string
	}{
		{
			"every instruction that names an image or a version",
			`# syntax=docker/dockerfile:1
ARG NODE=26.14.0
ARG VARIANT=alpine
FROM --platform=$BUILDPLATFORM docker.io/library/node:${NODE}-${VARIANT} AS build
RUN <<SQL
FROM node:1.0.0
SQL
RUN apk add \
    # a comment inside a continued line
    curl
FROM python:3.13 AS tools
ENV PHP_VERSION=8.4.20
COPY --from=build /app /app
COPY --from=nginx:1.30.0@sha256:abc /etc/nginx /etc/nginx
FROM build
RUN --mount=type=bind,from=golang:1.27.1,target=/go true
FROM scratch
FROM registry.example.test:5000/node:20.0.0
`,
			[]string{"go@1.27.1:16", "nginx@1.30.0:14", "node@26.14.0:02", "php@8.4.20:12", "~python@3.13:11"},
		},
		{
			"versions before a release",
			"FROM php:8.4.0RC4-cli\nFROM python:3.15.0a3-slim\nFROM mongo:8.2.0-rc0\nFROM rabbitmq:4.2.0-rc.1-management\nFROM ruby:3.4.0-preview1\nENV PHP_VERSION=8.5.0RC1\nFROM node:26.14.0-b5\n",
			[]string{"mongodb@8.2.0-rc0:03", "node@26.14.0:07", "php@8.4.0RC4:01", "php@8.5.0RC1:06", "python@3.15.0a3:02", "rabbitmq@4.2.0-rc.1:04", "ruby@3.4.0-preview1:05"},
		},
		{"tabs between the words", "FROM\tnode:20.0.0\tAS\tbuild\nENV\tPHP_VERSION\t8.4.20\nFROM\tbuild\n", []string{"node@20.0.0:01", "php@8.4.20:02"}},
		{"a last line that promises another one", "FROM node:20.0.0 \\", []string{"node@20.0.0:01"}},
		{"a last line that promises another one, with a line break", "FROM \\\n  node:20.0.0 \\\n\n", []string{"node@20.0.0:01"}},
		{
			"a value that looks like another variable",
			"FROM debian:12\nENV A=\"was NODE_VERSION=1.0.0\" PHP_VERSION=\"8.4.20\"\nENV B NODE_VERSION=2.0.0\nENV NGINX_VERSION 1.30.0\n",
			[]string{"nginx@1.30.0:04", "php@8.4.20:02"},
		},
		{"an ARG that another ARG names", "ARG NODE=20.0.0\nARG BASE=node:${NODE}-alpine\nFROM ${BASE}\n", []string{"node@20.0.0:01"}},
		{"a default that a stage takes over", "ARG NODE_VERSION=20.0.0\nFROM debian:12\nARG NODE_VERSION\n", []string{"node@20.0.0:01"}},
		{"a tag that a stage takes over", "ARG NODE_VERSION=20.0.0-alpine\nFROM debian:12\nARG NODE_VERSION\n", []string{"node@20.0.0:01"}},
		{"a default that no stage takes over", "ARG NODE_VERSION=20.0.0\nFROM debian:12\nENV PHP_VERSION=$NODE_VERSION\n", nil},
		{
			"a variable inside a stage",
			"ARG V=20.0.0\nFROM debian:12\nARG V=8.4.20\nENV PHP_VERSION=${V}\nFROM node:$V\nENV NGINX_VERSION=$V\n",
			[]string{"node@20.0.0:01", "php@8.4.20:03"},
		},
		{"an ARG without a default keeps the value", "FROM debian:12\nENV V=20.0.0\nARG V\nENV NODE_VERSION=v$V\n", []string{"node@20.0.0:02"}},
		{"a default that names a variable", "ARG A=20.0.0\nFROM node:${B:-$A}\nFROM nginx:${C:-${D:-1.30.0}}\n", []string{"nginx@1.30.0:03", "node@20.0.0:01"}},
		{"a version of two variables", "ARG MAJOR=20\nARG MINOR=1.2\nFROM node:${MAJOR}.${MINOR}\n", []string{"node@20.1.2:03"}},
		{"variables that double each other", doubled.String() + "FROM node:20.0.0$A63\nFROM nginx:1.30.0\n", []string{"nginx@1.30.0:66", "node@20.0.0:65"}},
		{"a word over two lines", "FROM node:20.\\\n0.0\n", []string{"node@20.0.0:01"}},
		{"a doubled backslash ends its line", "FROM node:20.0.0\nCOPY app C:\\\\app\\\\\nFROM nginx:1.30.0\n", []string{"nginx@1.30.0:03", "node@20.0.0:01"}},
		{
			"a backtick that joins lines",
			"# syntax=docker/dockerfile:1\n# Escape = `\r\nFROM node:20.0.0\nCOPY app C:\\app\\\nFROM `\n  nginx:1.30.0\n",
			[]string{"nginx@1.30.0:05", "node@20.0.0:03"},
		},
		{
			"a directive below another comment is a comment",
			"# Build\n# escape=`\nFROM node:20.0.0\nRUN `date` \\\n  && true `\nFROM nginx:1.30.0\n",
			[]string{"nginx@1.30.0:06", "node@20.0.0:03"},
		},
		{"a here-string", "FROM debian:12\nRUN cat <<< hello\nFROM nginx:1.30.0\n", []string{"nginx@1.30.0:03"}},
		{"a stage named like an image", "FROM node:20.0.0 AS Node\nFROM node\nCOPY --from=NODE /a /b\n", []string{"node@20.0.0:01"}},
		{"a heredoc only starts in RUN, COPY and ADD", "FROM debian:12\nCMD cat <<EOF\nFROM nginx:1.30.0\nEOF\n", []string{"nginx@1.30.0:03"}},
		{"an image in quotes", "FROM \"node:20.0.0\"\n", []string{"node@20.0.0:01"}},
		{"another name of Docker Hub", "FROM registry.docker.com/library/ruby:3.2.2-slim\n", []string{"ruby@3.2.2:01"}},
		{"a shift", "FROM debian:12\nRUN echo $((1 << BITS)) $((1<<2))\nFROM nginx:1.30.0\n", []string{"nginx@1.30.0:03"}},
		{"a heredoc without an end", "FROM debian:12\nRUN cat <<EOF\nFROM nginx:1.30.0\n", []string{"nginx@1.30.0:03"}},
		{"a heredoc without a name", "FROM debian:12\nRUN cat <<-\nFROM nginx:1.30.0\n-\n", []string{"nginx@1.30.0:03"}},
		{"a quote without an end", "FROM debian:12\nRUN cat <<EOF don't\nFROM nginx:1.30.0\nEOF\n", []string{"nginx@1.30.0:03"}},
		{
			"a heredoc in quotes is one of the inner shell",
			"FROM debian:12\nRUN sh -c 'cat <<EOF > /x\\nhi\\nEOF'\nFROM nginx:1.30.0\nRUN <<EOF\nFROM node:1.0.0\nEOF\n",
			[]string{"nginx@1.30.0:03"},
		},
		{
			"several heredocs in one line",
			"FROM debian:12\nRUN <<A cat > a && <<-'B C' cat > b && cat 3<< \"D\"\nFROM node:1.0.0\nA\nFROM node:2.0.0\n\tB C\nFROM node:3.0.0\nD\nFROM nginx:1.30.0\n",
			[]string{"nginx@1.30.0:09"},
		},
		{"a heredoc behind a here-string", "FROM debian:12\nRUN cat <<< <<EOF\nFROM node:1.0.0\nEOF\nFROM nginx:1.30.0\n", []string{"nginx@1.30.0:05"}},
		{
			"a heredoc in front of a Windows path",
			"# escape=`\nFROM debian:12\nCOPY <<EOF C:\\app\\\nFROM node:1.0.0\nEOF\nFROM nginx:1.30.0\n",
			[]string{"nginx@1.30.0:06"},
		},
		{
			"heredocs of ADD and COPY",
			"FROM debian:12\nADD <<EOF /a\nFROM node:1.0.0\nEOF\nCOPY <<EOF /b\nFROM node:2.0.0\nEOF\nFROM nginx:1.30.0\n",
			[]string{"nginx@1.30.0:08"},
		},
		{
			"the instruction behind ONBUILD",
			"FROM debian:12\nONBUILD COPY --from=node:20.0.0 /a /a\nonbuild\tRUN <<EOF\nFROM node:1.0.0\nEOF\nONBUILD ENV PHP_VERSION=8.4.20\nFROM nginx:1.30.0\n",
			[]string{"nginx@1.30.0:07", "node@20.0.0:02", "php@8.4.20:06"},
		},
		{
			"only a whole line ends a heredoc",
			"FROM debian:12\r\nRUN <<EOF\r\n  EOF\r\n\tEOF\r\nEOF \r\nFROM node:1.0.0\r\nEOF\r\nFROM nginx:1.30.0\r\n",
			[]string{"nginx@1.30.0:08"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			components, err := parseDockerfile("Dockerfile", []byte(tt.text))
			if err != nil {
				t.Fatal(err)
			}
			if got := describe(components); !slices.Equal(got, tt.want) {
				t.Errorf("got  %v\nwant %v", got, tt.want)
			}
		})
	}
}

// An update looks up whether the image of the new version exists.
func TestEveryVersionVariableHasAnImage(t *testing.T) {
	t.Parallel()
	for name, runtime := range versionVariables {
		if OfficialImage(runtime) == "" {
			t.Errorf("no image for %s", name)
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
		{"an argument of one without a value", "Dockerfile", "ARG VARIANT\nARG SUFFIX=$VARIANT\nARG TAG=26$VARIANT\nFROM node:26$SUFFIX\nFROM node:$TAG\nFROM node:${TAG}-slim\n", nil},
		{"an argument of a stage", "Dockerfile", "FROM alpine:3 AS a\nARG NODE=26\nFROM node:$NODE\n", []string{"alpine:3"}},
		{"values that are too long", "Dockerfile", "ARG A=" + long + "\nARG B=$A$A\nARG C=" + long + long + "\nFROM node:$A$A\nFROM node:26$B\nFROM node:26$C\nFROM node:26\n", []string{"node:26"}},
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
