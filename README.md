# Mendwire

[![CI](https://github.com/yezz123/mendwire/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/yezz123/mendwire/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/yezz123/mendwire?label=release)](https://github.com/yezz123/mendwire/releases/latest)
[![Go version](https://img.shields.io/github/go-mod/go-version/yezz123/mendwire)](go.mod)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

Mendwire finds vulnerable dependencies, runtimes and container images in your repositories, tests the updates, and opens pull requests. A person always decides what gets merged.

- **Finds urgent flaws early.** It reads [OSV.dev](https://osv.dev), the advisories that projects publish themselves, and [Cloudflare Zero Wire](https://radar.cloudflare.com/zero-wire), which often names an urgent flaw before the shared databases list the affected versions.
- **Shows what matters first.** Each finding says whether attackers [already use it](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) and [how likely attacks are](https://www.first.org/epss/). An AI agent can read your code and say, with proof, whether you are affected.
- **Fixes with tests.** Your own package manager makes the update, and your tests run before and after it. If they break, an agent can repair the update.
- **Keeps your tokens away from strangers' code.** The job that installs and tests your projects cannot write to GitHub.

![How Mendwire works: the run job reads, matches, updates and tests, the publish job opens pull requests and issues, and a person decides](docs/architecture.svg)

## Install

macOS and Linux, with [Homebrew](https://brew.sh):

```bash
brew install yezz123/tap/mendwire
```

Windows, with [Chocolatey](https://chocolatey.org), where people review each version, so a new one can take some days:

```powershell
choco install mendwire
```

Or with one command, for macOS and Linux:

```bash
curl -fsSL https://raw.githubusercontent.com/yezz123/mendwire/main/install.sh | sh
```

And for Windows:

```powershell
irm https://raw.githubusercontent.com/yezz123/mendwire/main/install.ps1 | iex
```

Both compare the checksum of the download, need no administrator, and copy one file. There are also [Docker images](docs/docker.md) and [files to download](https://github.com/yezz123/mendwire/releases). With Go, use `go install github.com/yezz123/mendwire/cmd/mendwire@latest`.

## Quick start

Go to a project and check it:

```bash
mendwire check
```

```text
lodash@4.17.20  package-lock.json
  high    CVE-2021-23337  fixed in 4.17.21  (EPSS 21%) Command Injection in lodash
  high    CVE-2026-4800   fixed in 4.18.0   (EPSS 3.1%) lodash vulnerable to Code Injection via `_.template`…
  medium  CVE-2020-28500  fixed in 4.17.21  (EPSS 7.4%) Regular Expression Denial of Service (ReDoS) in lodash
```

Then update what is vulnerable, and look at the changes with `git diff`:

```bash
mendwire fix
```

| Command | What it does |
| --- | --- |
| `mendwire check [DIR]` | Checks a project, or with `--rootfs /` the software in a container |
| `mendwire fix [DIR]` | Updates what is vulnerable |
| `mendwire triage [DIR]` | Lets an agent find out which vulnerabilities affect the project |
| `mendwire models [SEARCH]` | Lists AI models for the agent, with prices, and tests them |
| `mendwire run`, `publish`, `digest` | Look after many repositories, usually in a workflow |
| `mendwire config validate` | Checks `mendwire.yml` for mistakes |

`check` exits with 0 when nothing serious was found, 1 when something was, and 2 when the check could not finish. A check that could not reach a source never passes silently.

## Check every pull request

This workflow fails a pull request only for vulnerabilities that it adds, so old ones do not block your work:

```yaml
name: Mendwire
on: pull_request
permissions:
  contents: read
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          fetch-depth: 2
      - uses: yezz123/mendwire@v0.2.0
        with:
          fail-on: high
          only-new: "true"
```

## Look after many repositories

1. Create a private repository and copy [this example](examples/central) into it. List your repositories in its `mendwire.yml`.
2. Its workflow checks them twice a day. It starts in report mode, which writes a summary and keeps an issue for each vulnerability, with an owner and a deadline.
3. When you trust the results, [save a token](docs/setup.md#3-pull-requests), which takes one command, and change `mode` to `pull-request`.
4. To see what matters first, [turn on triage](docs/setup.md#4-the-agent-if-you-want-it).

## Check inside a docker build

Mendwire is only mounted during the build, so nothing of it stays in your image:

```dockerfile
FROM app AS checked
RUN --mount=type=bind,from=ghcr.io/yezz123/mendwire,source=/mendwire,target=/usr/local/bin/mendwire \
    ["mendwire", "check", "--rootfs", "/", "--fail-on", "high", "--ignore-unfixed"]
```

This also works in images without a shell. [Docker](docs/docker.md) explains the build cache and has a complete example.

## What it understands

| | Check | Fix |
| --- | --- | --- |
| JavaScript | npm, pnpm, Yarn, Bun | npm, pnpm |
| Python | uv, Poetry, PDM, Pipenv, `requirements*.txt` | uv, Poetry, PDM, `requirements*.txt` |
| Go, Rust, Ruby, PHP | `go.mod`, `Cargo.lock`, `Gemfile.lock`, `composer.lock` | the same |
| Runtimes | `.nvmrc`, `.python-version`, `.tool-versions` and similar | the same |
| Images | Dockerfiles and Compose files, for the official images of Node.js, Python, PHP, Ruby, Go, Java, nginx, httpd, HAProxy, PostgreSQL, MariaDB, MongoDB, Redis, Valkey, Memcached, RabbitMQ, WordPress and Grafana | tags and digests on Docker Hub |
| Containers | Alpine, Debian, Ubuntu, Wolfi and Chainguard packages, Node.js and Python packages, runtimes and Go binaries | no |

Mendwire only looks at exact versions. A dependency without a lockfile is listed as not checked. It can also run [Trivy, Gitleaks and zizmor](docs/configuration.md#other-tools) for a second opinion, leaked secrets and unsafe workflows.

## Documentation

| Use it | |
| --- | --- |
| [Setup](docs/setup.md) | tokens, issues, pull requests and the agent, step by step |
| [Configuration](docs/configuration.md) | every option in `mendwire.yml` |
| [Models and instructions](docs/agent.md) | choose an AI model from any provider, and change what the agent is told |
| [Docker](docs/docker.md) | checks during a build, and the published images |

| Understand it | |
| --- | --- |
| [How it works](docs/how-it-works.md) | what happens in a run, how triage decides, and the limits |
| [Architecture](docs/architecture.md) | the two jobs, what is sent where, and the code |
| [Security](SECURITY.md) | how to report a vulnerability in Mendwire |

To work on Mendwire, read [CONTRIBUTING.md](CONTRIBUTING.md) and [how releases are made](docs/releasing.md).

## License

[MIT](LICENSE)
