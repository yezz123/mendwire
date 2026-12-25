---
title: "What it checks"
description: "The languages, files and images that Mendwire can check, and those it can update."
icon: "list-checks"
---

| | Check | Fix |
| --- | --- | --- |
| <Icon icon="braces" /> JavaScript | npm, pnpm, Yarn, Bun | npm, pnpm |
| <Icon icon="code" /> Python | uv, Poetry, PDM, Pipenv, `requirements*.txt` and similar | uv, Poetry, PDM, `requirements*.txt` and similar |
| <Icon icon="file-code" /> Go, Rust, Ruby, PHP | `go.mod`, `Cargo.lock`, `Gemfile.lock`, `composer.lock` | the same |
| <Icon icon="cpu" /> Runtimes | `.nvmrc`, `.python-version`, `.tool-versions` and similar | the same |
| <Icon icon="layers" /> Images | Dockerfiles and Compose files, for [these official images](#official-images) | tags and digests on Docker Hub |
| <Icon icon="container" /> Containers | Alpine, Debian, Ubuntu, Wolfi and Chainguard packages, Node.js and Python packages, runtimes and Go binaries | no |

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

## Other tools

When Mendwire looks after many repositories, it can also start [Trivy, Gitleaks and zizmor](./configuration.md#other-tools): for a second opinion, for leaked passwords, and for unsafe workflows.

## Next

[Limits](./how-it-works.md#limits) says what Mendwire cannot see.
