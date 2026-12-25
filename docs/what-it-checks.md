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
| <Icon icon="key-round" /> Secrets | [Gitleaks](https://gitleaks.io) looks for passwords and keys. Mendwire shows the file and the line, never the secret | in [`mendwire check --also`](./check.md#look-for-secrets-and-unsafe-settings), [the GitHub Action](./action.md#look-for-secrets-and-unsafe-settings), and `mendwire run`, if you [turn it on](./configuration.md#other-tools) |
| <Icon icon="git-commit-vertical" /> Old secrets | Gitleaks also reads [the older commits](#secrets-in-older-commits), because a deleted password is still in them | only in `mendwire run` |
| <Icon icon="workflow" /> Workflows | [zizmor](https://docs.zizmor.sh) looks for unsafe settings in GitHub Actions | like secrets |
| <Icon icon="cloud" /> Servers and clouds | [Trivy](https://trivy.dev) looks for unsafe settings in [the files that describe them](#files-for-servers-and-clouds) | like secrets |
| <Icon icon="file-code" /> Your code | [an agent](./agent.md) says whether your code reaches a known vulnerability, and shows the lines behind its answer. It can also be not sure, or wrong, so read them. If there is no update, it can write [a temporary workaround](./how-it-works.md#workarounds) | in `mendwire triage` and `mendwire run`, if you turn it on. Workarounds only in `run` |

You solve secrets and unsafe settings yourself. The report says where they are. With [a tracker](./setup.md#2-tracking-issues), `mendwire publish` also keeps an issue for each of these four in a project, and it says what to do. For three common mistakes in workflows, it can also [propose the repair](./configuration.md#repairs-of-workflows), if you turn that on.

Trivy can also give a second opinion about vulnerable packages.

## Not yet

Use another tool for this, because Mendwire does not find it:

- <Icon icon="bug" /> **New mistakes in your own code,** such as an SQL injection or a missing access check. The agent only looks for ways to vulnerabilities that are already known.

## Secrets in older commits

If somebody commits a password and deletes it later, everybody who can read the repository can still find it. With `gitleaks_history` in [`scanners`](./configuration.md#other-tools), Mendwire reads the commits of all branches and tags. It names the commit, the file and the line, never the secret.

What to do with one:

1. Revoke it where it was made. Rewriting the history is not enough, because there can be copies of it.
2. Accept it with [`ignore`](./configuration.md), for one file or for a folder. It stays in the old commits, so Mendwire would name it again.

The first run takes longer. For Django, with 53,000 commits, a whole run took one and a half minutes on a laptop. Later runs only read the new commits, if you keep the file of `--memory`, as [the example](https://github.com/yezz123/mendwire/tree/main/examples/central) does. After 30 days, Mendwire reads all commits again.

Some secrets are not found:

- **In a merge.** Git does not show what somebody typed while solving a conflict. If it is still there, the check of the current files finds it.
- **In pull requests** whose commits are in no branch and no tag.
- **In a very large project,** if Gitleaks needs more than ten minutes. The run then says that it could not finish.

<Note>

`gitleaks_history` is newer than version 0.2.0. Until the next release, [build Mendwire yourself](./install.md#build-the-newest-version) to use it.

</Note>

## Files for servers and clouds

With `trivy_config` in [`scanners`](./configuration.md#other-tools), Mendwire looks for unsafe settings, such as a storage that everybody can read or a container that runs as root. It reads the files of:

- Terraform, and the plans that it writes as JSON
- Kubernetes and Helm
- Docker, only Dockerfiles
- CloudFormation, Azure Resource Manager and Ansible

It only reads files. It never asks a cloud or a cluster, so it cannot see what somebody changed there by hand. Some things stay unchecked:

- **Modules and charts from other places.** Mendwire does not download them. A Helm chart whose dependencies are not in the repository cannot be read at all, and the run says so.
- **A YAML file with a mistake.** Trivy does not take it for a Kubernetes file, and does not say so.

If a file or a chart cannot be read, the run fails and names it. Correct it, or leave it out with [`exclude_paths`](./configuration.md).

<Note>

`trivy_config` is newer than version 0.2.0. Until the next release, [build Mendwire yourself](./install.md#build-the-newest-version) to use it.

</Note>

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
