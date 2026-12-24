package inventory

import (
	"errors"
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
		{
			"variables that have to be set",
			"ARG NODE=20.0.0 GO=1.27.1\nFROM node:${NODE:?missing}\nFROM nginx:1.30.0-${VARIANT:?see-${HELP}}\nFROM php:${PHP:?missing}\nFROM ruby:${RUBY?}\nFROM golang:${GO?missing}\n",
			[]string{"go@1.27.1:01", "nginx@1.30.0:03", "node@20.0.0:01", "~php:04", "~ruby:05"},
		},
		{
			"forms that change a value", "ARG V=20.0.0 X=alpine\nFROM node:20.0.0${X:+-$X}\nFROM nginx:${V//_/.}\nFROM php:${V#v}\nFROM ruby:${V%%-*}\nFROM golang:${V:+${X}}\nFROM mariadb:12.0.2${X#a}\n",
			[]string{"mariadb@12.0.2:07", "node@20.0.0:02", "~go:06", "~nginx:03", "~php:04", "~ruby:05"},
		},
		{
			"a default for a changed value", "ARG TAG=v20.0.0 GONE\nARG NODE=${TAG#v}$GONE\nARG PHP=${GONE:+8.4.0}\nFROM node:${NODE:-18.0.0}\nFROM node:${NODE:+18.0.0}\nFROM php:${PHP:-8.3.0}\nFROM ruby:${TAG:+3.4.0}\n",
			[]string{"node@18.0.0:05", "php@8.3.0:06", "ruby@3.4.0:07", "~node:04"},
		},
		{
			"a registry that only the build knows", "ARG REGISTRY HUB=docker.io/\nFROM $REGISTRY/node:20.0.0\nFROM ${REGISTRY}/library/nginx:1.30.0\nFROM ${HUB%/}/php:8.4.0\nFROM $REGISTRY/ruby\nFROM $REGISTRY/acme/golang:1.27.0\nFROM $REGISTRY/$NAME:1.0.0\n",
			[]string{"nginx@1.30.0:03", "node@20.0.0:02", "php@8.4.0:04", "~ruby:05"},
		},
		{
			"a private registry that is changed", "ARG REGISTRY=registry.example.test/acme/ BASE=node:20.0.0-alpine\nFROM ${REGISTRY%/}/node:1.0.0\nFROM ${REGISTRY%%/*}/node:1.0.0\nFROM ${REGISTRY/.test/.com}node:1.0.0\nFROM ${BASE%-*}\nFROM ${GONE#v}/php:8.4.0\n",
			[]string{"php@8.4.0:06"},
		},
		{"variables inside each other", "FROM node:${A:-${B:-18.0.0}}\nFROM nginx:${A:-${B:-${C:-1.28.0}}}\nFROM php:8.4.0-${A:-${B:-${C:-cli}}}\n", []string{"node@18.0.0:01", "php@8.4.0:03", "~nginx:02"}},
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
		{
			"a directive without a value is a comment",
			"# syntax=\r\n# escape=`\nFROM node:20.0.0\nRUN echo `\nFROM nginx:1.30.0\n",
			[]string{"nginx@1.30.0:05", "node@20.0.0:03"},
		},
		{"a here-string", "FROM debian:12\nRUN cat <<< hello\nFROM nginx:1.30.0\n", []string{"nginx@1.30.0:03"}},
		{"a stage named like an image", "FROM node:20.0.0 AS Node\nFROM node\nCOPY --from=NODE /a /b\n", []string{"node@20.0.0:01"}},
		{"a heredoc only starts in RUN, COPY and ADD", "FROM debian:12\nCMD cat <<EOF\nFROM nginx:1.30.0\nEOF\n", []string{"nginx@1.30.0:03"}},
		{"an image in quotes", "FROM \"node:20.0.0\"\n", []string{"node@20.0.0:01"}},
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

// Each of these files is small, and would take gigabytes of memory without a
// limit.
func TestVariablesThatFillTheMemory(t *testing.T) {
	t.Parallel()
	const enough = maxFilledIn/maxExpanded + 1
	start := "ARG BIG=" + strings.Repeat("a", maxExpanded) + "\nFROM golang:1.27.1\nARG BIG\n"
	for name, text := range map[string]string{
		"many lines":  start + strings.Repeat("ENV COPY=$BIG\n", enough),
		"one line":    start + "ENV" + strings.Repeat(" COPY=$BIG", enough) + "\n",
		"many images": start + strings.Repeat("FROM $BIG\n", enough),
		"many copies": start + strings.Repeat("COPY --from=$BIG /a /a\n", enough),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			components, err := parseDockerfile("Dockerfile", []byte(text))
			if !errors.Is(err, errRepeats) || len(components) > 0 {
				t.Errorf("got %d components, %v", len(components), err)
			}
		})
	}
	components, err := parseDockerfile("Dockerfile", []byte(start+strings.Repeat("ENV COPY=$BIG\n", 1000)))
	if err != nil || len(components) != 1 {
		t.Errorf("got %d components, %v", len(components), err)
	}
	full := dockerfile{filledIn: maxFilledIn + 1}
	if got := full.expand("a", 1, nil); got.text != "" || !got.open {
		t.Errorf("a full file still fills in %+v", got)
	}
}
