# syntax=docker/dockerfile:1

# Checks the finished image during `docker build`, and fails the build when it
# contains something vulnerable. Mendwire is only mounted, so none of it ends up
# in the image.

ARG MENDWIRE=ghcr.io/yezz123/mendwire:latest
ARG BASE=node:26-alpine

FROM ${MENDWIRE} AS mendwire

FROM ${BASE} AS app
# Take the security updates released since the base image was built, and remove
# package managers: they bring dozens of packages that the app never uses.
RUN apk upgrade --no-cache \
    && rm -rf /usr/local/lib/node_modules /usr/local/bin/npm /usr/local/bin/npx
WORKDIR /app
COPY package.json ./
USER node
CMD ["node", "--version"]

# The last stage is the one that `docker build` builds, so the check always runs.
# It is the app plus one empty layer. The exec form also works without a shell.
FROM app AS checked
USER root
RUN --mount=type=bind,from=mendwire,source=/mendwire,target=/usr/local/bin/mendwire \
    --mount=type=secret,id=github_token,env=GITHUB_TOKEN \
    ["mendwire", "check", "--rootfs", "/", "--fail-on", "high", "--ignore-unfixed"]
USER node
