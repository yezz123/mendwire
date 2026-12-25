---
title: "Check a project"
description: "Find out what is vulnerable in a project, and what matters first."
icon: "shield-check"
---

Go to the folder of your project, or name it:

```bash
mendwire check path/to/project
```

Mendwire reads the [files that it knows](./what-it-checks.md), and looks up every exact version. It changes nothing, installs nothing, and runs no code of your project.

## Read the report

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

| Part | What it says |
| --- | --- |
| <Icon icon="package-check" /> `lodash@4.17.20` | the package, and the version that you use |
| <Icon icon="layers" /> `package-lock.json` | the file that asks for it |
| <Icon icon="gauge" /> `high` | how bad it can be: `low`, `medium`, `high` or `critical` |
| <Icon icon="book-open" /> `CVE-2021-23337` | the public number of the vulnerability. Search for it to read more |
| <Icon icon="wrench" /> `fixed in 4.17.21` | the first version without it, or `no fix yet` |
| <Icon icon="radar" /> `EPSS 21%` | the chance of attacks in the next 30 days |
| <Icon icon="bell" /> `exploited` | attackers already use it. Update this first |
| <Icon icon="hand" /> `!` at the start of a line | Cloudflare Zero Wire calls it urgent |

A line that starts with `note:` is about something you should look at, such as a file without a lockfile. It never fails the check. `problem:` says what could not be read.

## Passed or failed

A script or a workflow can use the exit code:

| Code | Means |
| --- | --- |
| `0` | nothing serious was found |
| `1` | something was found that counts |
| `2` | the check could not finish, so nobody knows |

A vulnerability counts when it is `high` or worse, when nobody has rated it yet, or when attackers use it. [What counts](./configuration.md#what-counts) has the exact rule. Change the limit with `--fail-on`:

```bash
mendwire check --fail-on critical
```

`--ignore-unfixed` leaves out what has no fix yet.

## Save the report

`--output` writes a file, and you still see the list. Use it more than once for more files:

```bash
mendwire check --output json=report.json --output markdown=report.md
```

| Format | Good for |
| --- | --- |
| `table` | reading it in a terminal |
| `markdown` | an issue or a comment |
| `json` | your own scripts |
| `sarif` | [code scanning](./action.md#show-the-result-in-code-scanning) on GitHub, and other tools |

## Accept a vulnerability

Sometimes a vulnerability does not matter to you. Write that down in a file named `mendwire.yml` in your project, with a reason:

```yaml
version: 1
ignore:
  - id: CVE-2020-28500
    reason: We never call this function with text from users.
    until: 2027-03-31
```

After the day in `until`, the finding comes back, so nobody forgets it. Leave `until` out to accept it for good. [Configuration](./configuration.md) has all options.

## Look for secrets and unsafe settings

`--also` starts other tools, which look for problems in your own files:

```bash
mendwire check --also secrets,workflows,infrastructure,code
```

| Name | Finds |
| --- | --- |
| <Icon icon="key-round" /> `secrets` | passwords and keys, with [Gitleaks](https://gitleaks.io) |
| <Icon icon="bug" /> `code` | [mistakes in your own code](./what-it-checks.md#mistakes-in-your-own-code), such as an SQL injection, and [unsafe use of AI](./what-it-checks.md#unsafe-use-of-ai), with [Opengrep](https://www.opengrep.dev) |
| <Icon icon="workflow" /> `workflows` | unsafe GitHub Actions workflows, with [zizmor](https://docs.zizmor.sh) |
| <Icon icon="cloud" /> `infrastructure` | unsafe settings of [servers, containers and clouds](./what-it-checks.md#files-for-servers-and-clouds), with [Trivy](https://trivy.dev) |

This needs [Docker](https://docs.docker.com/get-started/get-docker/). The tools have no network there, and cannot change your files. The first time takes longer, because Docker downloads them.

```text
In the project's own files
  critical  gitleaks/private-key          deploy.sh:3                 looks like a secret: private key
  high      zizmor/dangerous-triggers     .github/workflows/ci.yml:4  use of fundamentally insecure workflow trigger

No known vulnerabilities in 212 components in 1 file.
Found 2 problems in the project's own files: 1 critical, 1 high.
2 of them count against this check (high or worse, or unrated).
```

- <Icon icon="eye-off" /> **No report shows a secret,** only its file and its line. Revoke it where it was made, because deleting the line is not enough.
- <Icon icon="gauge" /> **A problem counts** when it is as bad as `--fail-on` says, or when nobody rated it. Every secret is `critical`.
- <Icon icon="folder" /> **Files that Git ignores** are left out, such as `.env`. So are the folders in [`exclude_paths`](./configuration.md).
- <Icon icon="file-warning" /> **A file that a tool cannot read** makes the check incomplete, for example a workflow with a mistake in it. The report names it. Only for `code` it is a `low` problem and the check goes on, because Opengrep does not know every way to write correct code.
- <Icon icon="check" /> **To accept a problem,** write its name into `ignore`, such as `gitleaks/private-key`, and the file as `path`.

## See what uses AI

<Note>

This part is newer than version 0.3.0. To use it today, [build Mendwire yourself](./install.md#build-the-newest-version).

</Note>

`--ai` lists what your project uses AI for, and in which file:

```bash
mendwire check --ai
```

```text
What this project uses AI for
  provider     OpenAI             package.json:7, src/chat.ts:1
  model        gpt-6.3-astra      src/chat.ts:12
  library      Vercel AI SDK      package.json:6
  agent        Claude Code        .github/workflows/review.yml:14, CLAUDE.md
  tool server  files              .mcp.json:3, starts npx @acme/files, in any version
  tool server  issues             .mcp.json:7, at mcp.acme.example
```

| Kind | Is |
| --- | --- |
| <Icon icon="cloud" /> `provider` | a service that answers your code, or a server for models on your own computer |
| <Icon icon="cpu" /> `model` | a name of a model in the code or the settings |
| <Icon icon="package-check" /> `library` | a package to build with models or agents |
| <Icon icon="bot" /> `agent` | an agent that works on the project, because a workflow starts it or a file has instructions for it |
| <Icon icon="wrench" /> `tool server` | an MCP server in the settings of an agent. "In any version" means that each start can download other code |

- <Icon icon="scale" /> **The list judges nothing,** and never fails the check. `--also code` looks for [unsafe use of AI](./what-it-checks.md#unsafe-use-of-ai).
- <Icon icon="hard-drive" /> **It needs no Docker and no key,** and sends nothing away. It only knows names, so it cannot see a service that your code reaches under a name of your own.
- <Icon icon="eye-off" /> **It shows no key.** Of a tool server, you see its name, what it starts, or the computer that it is on.
- <Icon icon="folder" /> **Files that Git ignores,** installed packages, lockfiles and texts such as a README are left out.

## More ways to check

- <Icon icon="git-pull-request" /> **Only what a change adds:** [compare with an older version](./configuration.md#only-what-a-change-adds).
- <Icon icon="container" /> **An image:** [check its files](./docker.md).
- <Icon icon="search" /> **A second opinion:** `--trivy-report` adds what [Trivy](https://trivy.dev) found.
- <Icon icon="bot" /> **Does it affect me?** [Ask an agent](./agent.md) with `mendwire triage`.

## Next

[Fix what you found](./fix.md).
