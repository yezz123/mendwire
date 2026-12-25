<h1>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/logo/mendwire-dark.svg">
    <img src="docs/logo/mendwire-light.svg" alt="Mendwire" height="64">
  </picture>
</h1>

[![CI](https://github.com/yezz123/mendwire/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/yezz123/mendwire/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/yezz123/mendwire?label=release)](https://github.com/yezz123/mendwire/releases/latest)
[![Go version](https://img.shields.io/github/go-mod/go-version/yezz123/mendwire)](go.mod)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

Mendwire finds vulnerable dependencies, runtimes and container images, updates them, and tests the result. Use it on your computer, in pull requests, in a docker build, or to look after many repositories at once. A person always decides what gets merged.

[Quick start](#quick-start) · [Install](#install) · [Pull requests](#check-every-pull-request) · [Many repositories](#look-after-many-repositories) · [Dashboard](#see-what-it-does) · [Docker](#check-inside-a-docker-build) · [Documentation](#documentation)

## Why Mendwire

- **It hears about flaws early.** Besides [OSV.dev](https://osv.dev), it reads the advisories that projects publish themselves and [Cloudflare Zero Wire](https://radar.cloudflare.com/zero-wire). These often name an urgent flaw before the shared databases list the affected versions.
- **It shows what matters first.** Each finding says whether attackers [already use it](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) and [how likely attacks are](https://www.first.org/epss/).
- **It tests its updates.** Your own package manager makes the update, and your tests run before and after it.
- **It keeps your tokens away from strangers' code.** The job that installs and tests your projects cannot write to GitHub.
- **AI is optional.** An agent can find out, with proof from your code, whether a vulnerability affects you, and repair an update that breaks your tests. It is off until you turn it on, and works with models from many providers. [A map of the code](docs/agent.md#a-map-of-the-code) can spare it from reading whole files.

## Quick start

[Install Mendwire](#install), go to a project and check it. This needs no account and no configuration:

```bash
mendwire check
```

```text
lodash@4.17.20  package-lock.json
  high    CVE-2021-23337  fixed in 4.17.21  (EPSS 21%) Command Injection in lodash
  high    CVE-2026-4800   fixed in 4.18.0   (EPSS 3.1%) lodash vulnerable to Code Injection via `_.template`…
  medium  CVE-2020-28500  fixed in 4.17.21  (EPSS 7.4%) Regular Expression Denial of Service (ReDoS) in lodash
  medium  CVE-2025-13465  fixed in 4.17.23  (EPSS 2.0%) Lodash has Prototype Pollution Vulnerability in…

Found 4 vulnerabilities in 1 component in 1 file: 2 high, 2 medium.
2 of them count against this check (high or worse, unrated, or urgent).
4 in what the project runs, 0 only in tools for development, tests or docs.
```

EPSS is the chance of attacks in the next 30 days. Now update what counts against the check, or everything with `--all`. Then look at the changes with `git diff`:

```bash
mendwire fix
```

## Install

| System | Command |
| --- | --- |
| macOS, Linux | `brew install yezz123/tap/mendwire` |
| Windows | `choco install mendwire` |
| Go | `go install github.com/yezz123/mendwire/cmd/mendwire@latest` |
| Docker | `docker run --rm -v "$PWD:/work:ro" ghcr.io/yezz123/mendwire check` |

Without a package manager, on macOS and Linux:

```bash
curl -fsSL https://raw.githubusercontent.com/yezz123/mendwire/main/install.sh | sh
```

And on Windows:

```powershell
irm https://raw.githubusercontent.com/yezz123/mendwire/main/install.ps1 | iex
```

Both scripts compare the checksum of the download and need no administrator. [Install](docs/install.md) shows how to choose a version, update and remove Mendwire.

## Commands

| Command | What it does |
| --- | --- |
| `mendwire check [DIR]` | Checks a project, or with `--rootfs /` the software in a container |
| `mendwire fix [DIR]` | Updates what counts against the check, or everything vulnerable with `--all` |
| `mendwire triage [DIR]` | Lets an agent find out which vulnerabilities affect the project |
| `mendwire models [SEARCH]` | Lists AI models for the agent, with prices, and tests them |
| `mendwire eval` | Measures how well the agent answers, on questions that people labelled |
| `mendwire run`, `publish`, `digest` | Look after many repositories, usually in a workflow |
| `mendwire memory pull`, `push` | Keep what a team of agents learned in a database between two runs |
| `mendwire access` | Shows what Mendwire can reach on GitHub, and what is missing |
| `mendwire tui` | Shows what Mendwire does on this computer, and starts the other commands, with keys in your terminal |
| `mendwire dashboard` | Shows the same on a page in your browser |
| `mendwire config validate` | Checks `mendwire.yml` for mistakes |

`check` exits with 0 when nothing serious was found, and 1 when something was. `fix` exits with 0 when nothing is left to update, and 1 when an update did not work. Both exit with 2 when they could not finish. [Commands](docs/commands.md) lists every option.

## Check every pull request

Save this as `.github/workflows/mendwire.yml`. It fails a pull request only for vulnerabilities that it adds, so old ones do not block your work:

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

[GitHub Action](docs/action.md) explains every input and output, and shows how to send the result to code scanning.

## Look after many repositories

![How Mendwire works: the run job reads, matches, updates and tests, the publish job opens pull requests and issues, and a person decides](docs/architecture.svg)

One private repository can check all your others twice a day. It keeps an issue for each serious vulnerability, with an owner and a deadline, and opens tested pull requests when you turn that on.

[Setup](docs/setup.md) shows how, step by step. It starts with reports only, which need no token.

You can also open the pull requests from your own computer. Mendwire then uses the login of the [`gh`](https://cli.github.com) command, or [a GitHub App of your own](docs/setup.md#a-github-app-instead-of-tokens) with fewer rights, which it creates with you.

## See what it does

`mendwire tui` shows in your terminal what the agents work on and cost, the runs, the pull requests, the triage, the log, and everything that waits for you:

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/terminal/overview-dark.webp">
  <img src="docs/terminal/overview-light.webp" alt="Mendwire in a terminal: what waits for you, open pull requests, cost and tokens of the week, and a team of agents at work. The data is invented.">
</picture>

You can start the other commands there, too. What changes something or costs money asks you first. Press `?` to see all keys. Scripts and workflows do not need it: every command works the same without it. [In your terminal](docs/terminal.md) explains the pages and keys.

If you like a browser more, press `d`, or run `mendwire dashboard`:

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/dashboard/overview-dark.webp">
  <img src="docs/dashboard/overview-light.webp" alt="The dashboard: what waits for you, open pull requests, cost and tokens of the week, and a team of agents at work. The data is invented.">
</picture>

This page only reads, never gets a key, and only your computer can open it. It is not part of a release yet. [The dashboard](docs/dashboard.md) shows how to build it.

## Check inside a docker build

The build fails when the image has a serious vulnerability. Mendwire is only mounted, so nothing of it stays in your image:

```dockerfile
FROM app AS checked
USER root
RUN --mount=type=bind,from=ghcr.io/yezz123/mendwire,source=/mendwire,target=/usr/local/bin/mendwire \
    ["mendwire", "check", "--rootfs", "/", "--fail-on", "high", "--ignore-unfixed"]
USER node
```

The check needs root to read every file. The last line switches back to your own user; leave out both `USER` lines if your image has none. This also works in images without a shell. [Docker](docs/docker.md) has a complete example, and explains the build cache.

## What it understands

Mendwire reads the lockfiles of JavaScript, Python, Go, Rust, Ruby and PHP, version files such as `.nvmrc`, Dockerfiles and Compose files, and the packages in a container. [What it checks](docs/what-it-checks.md) lists them all, and says which ones it can update.

It looks at exact versions, so a dependency without a lockfile is listed as not checked.

## Documentation

| Page | Read it to |
| --- | --- |
| **Start** | |
| [Install](docs/install.md) | install, update or remove Mendwire |
| [Check a project](docs/check.md) | read the report, and accept what does not matter |
| [Fix a project](docs/fix.md) | update what is vulnerable |
| **Use it on GitHub** | |
| [GitHub Action](docs/action.md) | check every pull request, and use the result |
| [Many repositories](docs/setup.md) | look after all your projects, step by step |
| [Docker](docs/docker.md) | check images, during a build or later |
| [In your terminal](docs/terminal.md) | watch the work and start commands, with keys |
| [The dashboard](docs/dashboard.md) | watch the work, the cost and what waits for you, in your browser |
| **Add an AI agent** | |
| [Models and instructions](docs/agent.md) | choose an AI model, and change what the agent is told |
| [A team of agents](docs/team.md) | let several agents work on one question or change |
| [What the agents know](docs/memory.md) | tell the agents about your organization and your regions |
| [A memory in a database](docs/memory-database.md) | keep what a team learned from run to run in a workflow |
| [The eval](docs/eval.md) | measure how well the agent answers |
| **Look something up** | |
| [Commands](docs/commands.md) | find a command or an option |
| [Configuration](docs/configuration.md) | find an option of `mendwire.yml` |
| [What it checks](docs/what-it-checks.md) | see the languages, files and images |
| [Words](docs/glossary.md) | understand a word |
| **Understand and solve** | |
| [How it works](docs/how-it-works.md) | follow a run, the priorities and the limits |
| [Safety and privacy](docs/safety.md) | see who may do what, and what is sent where |
| [Problems and answers](docs/troubleshooting.md) | solve a problem |
| [Architecture](docs/architecture.md) | change Mendwire itself |

## Help and contributing

- **Questions, bugs and ideas:** [open an issue](https://github.com/yezz123/mendwire/issues/new/choose). Leave out secrets, and the names of private projects.
- **A vulnerability in Mendwire:** report it [in private](SECURITY.md).
- **Changes:** read [CONTRIBUTING.md](CONTRIBUTING.md) first. Coding agents start with [AGENTS.md](AGENTS.md).
- **For everybody:** the [code of conduct](CODE_OF_CONDUCT.md), and what we know about [accessibility](ACCESSIBILITY.md).

## License

[MIT](LICENSE). The dashboard also has [parts by others](dashboard/NOTICE.md) with their own terms, and so do [the guides for the agent](skills/guides/NOTICE.md).
