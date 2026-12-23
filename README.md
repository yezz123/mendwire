# Mendwire

[![CI](https://github.com/yezz123/mendwire/actions/workflows/ci.yml/badge.svg)](https://github.com/yezz123/mendwire/actions/workflows/ci.yml)

Mendwire finds vulnerable dependencies, runtimes and container images in many repositories, and proposes tested fixes as pull requests. A person always decides what gets merged.

It reads [OSV.dev](https://osv.dev), the advisories that projects publish in their own repositories, and [Cloudflare Zero Wire](https://radar.cloudflare.com/zero-wire) with the CVE records behind it. Zero Wire often names an urgent flaw before the shared databases list the affected versions. Each finding also says whether attackers already use it, from [CISA's catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), and how likely attacks are, from [EPSS](https://www.first.org/epss/).

```mermaid
flowchart LR
  feeds[OSV, vendor advisories, Zero Wire] --> run
  repos[Your repositories] --> run
  run[run: check, triage, update, test<br/>read-only] --> results[(results)]
  results --> publish[publish: pull requests, issues<br/>write token, runs no project code]
  publish --> person[A person reviews and merges]
```

## Quick start

With Go installed, build `bin/mendwire` from a checkout:

```bash
make build
```

Then check a project:

```bash
bin/mendwire check path/to/project
```

| Command | What it does |
| --- | --- |
| `mendwire check [DIR]` | Checks a project, or with `--rootfs /` the software in a container. With `--trivy` it also runs [Trivy](docs/how-it-works.md#trivy) in a container, and with `--trivy-report` it reads a report from Trivy. With `--gitleaks` and `--zizmor` it also looks for [secrets and unsafe GitHub workflows](docs/how-it-works.md#secrets-and-workflows) |
| `mendwire fix [DIR]` | Updates what is vulnerable, with the project's own package manager |
| `mendwire triage [DIR]` | Lets an agent read the code to find out which vulnerabilities affect the project, with proof |
| `mendwire models [SEARCH]` | Lists AI models for the agent, with prices. `mendwire models test MODEL` tries one on small jobs with known results |
| `mendwire run` | Checks every repository in `mendwire.yml` and prepares updates |
| `mendwire publish` | Opens the pull requests and updates the tracking issues |
| `mendwire digest` | Sums up the past week |
| `mendwire config validate` | Checks `mendwire.yml` for mistakes |

`check` exits with 0 when nothing serious was found, 1 when something was, and 2 when the check could not finish. A check that could not reach a source never passes silently.

## Look after many repositories

1. List your repositories in [`mendwire.yml`](mendwire.yml).
2. The [Mendwire workflow](.github/workflows/mendwire.yml) checks them twice a day. It starts in report mode, which writes a summary and keeps an issue for each vulnerability.
3. When you trust the results, [add a token](docs/setup.md#3-pull-requests) and change `mode` to `pull-request`.
4. To see what matters first, [turn on triage](docs/setup.md#4-the-agent-if-you-want-it). An agent then says for each vulnerability whether it affects the project, and shows the proof.

## Check inside a docker build

Mendwire is only mounted during the build, so nothing of it stays in your image:

```dockerfile
FROM app AS checked
RUN --mount=type=bind,from=ghcr.io/yezz123/mendwire,source=/mendwire,target=/usr/local/bin/mendwire \
    ["mendwire", "check", "--rootfs", "/", "--fail-on", "high", "--ignore-unfixed"]
```

This also works in images without a shell. [docs/docker.md](docs/docker.md) explains the build cache and has a complete example.

## Check in GitHub Actions

```yaml
permissions:
  contents: read
steps:
  - uses: actions/checkout@v7
  - uses: yezz123/mendwire@main
    with:
      fail-on: high
```

While this repository is private, other repositories can only use the action after you allow it under **Settings > Actions > General > Access**.

## What it understands

| | Check | Fix |
| --- | --- | --- |
| JavaScript | npm, pnpm, Yarn, Bun | npm, pnpm |
| Python | uv, Poetry, PDM, Pipenv, `requirements*.txt` | uv, Poetry, PDM, `requirements*.txt` |
| Go, Rust, Ruby, PHP | `go.mod`, `Cargo.lock`, `Gemfile.lock`, `composer.lock` | the same |
| Runtimes | `.nvmrc`, `.python-version`, `.tool-versions` and similar | the same |
| Images | Dockerfiles and Compose files, for the official images of Node.js, Python, PHP, Ruby, Go, Java, nginx, httpd, HAProxy, PostgreSQL, MariaDB, MongoDB, Redis, Valkey, Memcached, RabbitMQ, WordPress and Grafana | tags and digests on Docker Hub |
| Containers | Alpine, Debian, Ubuntu, Wolfi and Chainguard packages, Node.js and Python packages, runtimes and Go binaries | no |

Mendwire only looks at exact versions. A dependency without a lockfile is listed as not checked.

## Documentation

- [Setup](docs/setup.md): the token, triage, the agent, and the step from reports to pull requests
- [Models and instructions](docs/agent.md): choose an AI model from any provider, and change what the agent is told
- [Configuration](docs/configuration.md): every option in `mendwire.yml`
- [Docker](docs/docker.md): checks during a build, and the published images
- [How it works](docs/how-it-works.md): the design, what is sent where, and the limits

## Development

```bash
make help
```

`make test`, `make lint` and `make docker test-docker` run what CI runs. Linting and the Docker tests need Docker.
