---
title: "What it checks"
description: "What Mendwire can check and update, and what it cannot check yet."
icon: "list-checks"
---

## Known vulnerabilities

Mendwire compares the exact versions that you use with lists of known vulnerabilities:

| | Check | Fix |
| --- | --- | --- |
| <Icon icon="braces" /> JavaScript | npm, pnpm, Yarn, Bun | npm, pnpm |
| <Icon icon="code" /> Python | uv, Poetry, PDM, Pipenv, `requirements*.txt` and similar | uv, Poetry, PDM, `requirements*.txt` and similar |
| <Icon icon="file-code" /> Go, Rust, Ruby, PHP | `go.mod`, `Cargo.lock`, `Gemfile.lock`, `composer.lock` | the same |
| <Icon icon="cpu" /> Runtimes | `.nvmrc`, `.python-version`, `.tool-versions` and similar | the same |
| <Icon icon="layers" /> Images | Dockerfiles and Compose files, for [these official images](#official-images) | tags and digests on Docker Hub |
| <Icon icon="container" /> Containers | Alpine, Debian, Ubuntu, Wolfi and Chainguard packages, Node.js and Python packages, runtimes and Go binaries | no |

## In your own files

| | What Mendwire does | When |
| --- | --- | --- |
| <Icon icon="key-round" /> Secrets | [Gitleaks](https://gitleaks.io) looks for passwords and keys. Mendwire shows the file and the line, never the secret | in `mendwire run`, if you [turn it on](./configuration.md#other-tools) |
| <Icon icon="workflow" /> Workflows | [zizmor](https://docs.zizmor.sh) looks for unsafe settings in GitHub Actions | the same |
| <Icon icon="file-code" /> Your code | [an agent](./agent.md) says whether your code reaches a known vulnerability, and shows the lines behind its answer. It can also be not sure, or wrong, so read them. If there is no update, it can write [a temporary workaround](./how-it-works.md#workarounds) | in `mendwire triage` and `mendwire run`, if you turn it on. Workarounds only in `run` |

You solve secrets and most unsafe workflows yourself. For three common mistakes in workflows, Mendwire can [propose the repair](./configuration.md#repairs-of-workflows), if you turn that on. The summary of the run says where they are. With [a tracker](./setup.md#2-tracking-issues), `mendwire publish` also keeps an issue for the secrets of each project and one for its workflows, and they say what to do. [Trivy](https://trivy.dev) can also give a second opinion about vulnerable packages.

## Not yet

Use another tool for these, because Mendwire does not find them:

- <Icon icon="bug" /> **New mistakes in your own code,** such as an SQL injection or a missing access check. The agent only looks for ways to vulnerabilities that are already known.
- <Icon icon="cloud" /> **Files for servers and clouds,** such as those of Terraform and Kubernetes.
- <Icon icon="git-commit-vertical" /> **Secrets in older commits.** Only the current files are read.
- <Icon icon="git-pull-request" /> **Secrets and workflows in a pull request.** `mendwire check` and [the GitHub Action](./action.md) only look for known vulnerabilities.

## Lockfiles

Mendwire looks at exact versions. A lockfile has them, and a file such as `package.json` often has not: `^4.17.0` can be many versions. So a dependency without a lockfile is listed as not checked. Let your package manager make one, for example with `npm install`, and commit it.

## Official images

Node.js, Python, PHP, Ruby, Go, Java, nginx, httpd, HAProxy, PostgreSQL, MariaDB, MongoDB, Redis, Valkey, Memcached, RabbitMQ, WordPress and Grafana.

For any other image, [check its files](./docker.md#check-an-image-you-already-have).

## Where the news comes from

| Source | What it adds |
| --- | --- |
| <Icon icon="database" /> [OSV.dev](https://osv.dev) | the shared database of known vulnerabilities |
| <Icon icon="book-open" /> The projects' own security pages on GitHub | news that is often earlier than the shared database. You can [add more projects](./configuration.md) with `watch` |
| <Icon icon="radar" /> [Cloudflare Zero Wire](https://radar.cloudflare.com/zero-wire) | urgent warnings, often before a list of the affected versions exists |
| <Icon icon="bell" /> [CISA](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | which vulnerabilities attackers already use |
| <Icon icon="gauge" /> [EPSS](https://www.first.org/epss/) | the chance of attacks in the next 30 days |

[Safety and privacy](./safety.md#what-leaves-your-computer) says what each of them learns about you.

## Next

[Limits](./how-it-works.md#limits) says what Mendwire cannot see.
