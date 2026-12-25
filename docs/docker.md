---
title: "Check images with Docker"
sidebarTitle: "Docker"
description: "Check an image while you build it, or one that you already have."
icon: "container"
---

## Check an image while it is built

[examples/docker/Dockerfile](https://github.com/yezz123/mendwire/blob/main/examples/docker/Dockerfile) is a complete example. The idea is a last stage that adds only the check:

```dockerfile
# syntax=docker/dockerfile:1
FROM node:26-alpine AS app
# ... your image ...
USER node

FROM app AS checked
USER root
RUN --mount=type=bind,from=ghcr.io/yezz123/mendwire,source=/mendwire,target=/usr/local/bin/mendwire \
    --mount=type=secret,id=github_token,env=GITHUB_TOKEN \
    ["mendwire", "check", "--rootfs", "/", "--fail-on", "high", "--ignore-unfixed"]
USER node
```

- **It is the last stage on purpose.** `docker build` builds the last stage by default. BuildKit skips stages that nothing needs, so a check in a side stage would never run.
- **Nothing is added to the image.** Mendwire is mounted for one command. The stage adds one empty layer.
- **It needs no shell and no certificates** in the image, because of the `["…"]` form and because Mendwire brings its own.
- **It runs as root** to be able to read every file. The last line switches back.
- **The secret is optional.** It gives a higher rate limit for vendor advisories.

### The build cache hides new vulnerabilities

Docker repeats a step only when its input changes. New vulnerabilities do not change your image, so a cached check stays green. Run the check again every time, while the rest stays cached:

```bash
docker build --no-cache-filter checked --secret id=github_token,env=GITHUB_TOKEN .
```

To build without the check, for example while the network is down:

```bash
docker build --target app .
```

### When the check fails

Most findings in a fresh image come from the base image:

- Take the updates released since it was built: `apk upgrade --no-cache`, or `apt-get update && apt-get upgrade`.
- Remove package managers from the final image. The npm in the Node.js images brings more than 100 packages, and some of them are often vulnerable.
- `--ignore-unfixed` leaves out what nobody can fix yet. Debian images have many of those.

A check that cannot reach a source or the CISA list of exploited vulnerabilities fails with exit code 2. If you prefer a build that continues, add `--allow-partial`.

## Check an image you already have

Copy its files out, and check the folder. The image is never started:

```bash
docker create --name to-check nginx:1.29
```

```bash
mkdir rootfs && docker export to-check | tar -x -C rootfs
```

```bash
mendwire check --rootfs rootfs; docker rm to-check
```

## Check a project with Docker

```bash
docker run --rm -v "$PWD:/work:ro" ghcr.io/yezz123/mendwire check
```

## Images

| Tag | Contents |
| --- | --- |
| `latest`, `1`, `1.2.3` | Mendwire alone, 24 MB, no shell, not root |
| `runner`, `1-runner`, `1.2.3-runner` | with Git, npm, uv and Go, for `fix` and `run` |

Both are built for amd64 and arm64, and signed. To try a change, build them yourself as `ghcr.io/yezz123/mendwire:dev` and `:dev-runner`:

```bash
make docker
```

The `runner` image has no Docker, so the [other tools](./configuration.md#other-tools) cannot run in it. It contains npm with the packages that npm bundles, so a check of that image can report vulnerabilities that only a new npm release can fix.
