---
title: "Commands"
description: "Every command and every option."
icon: "terminal"
---

`mendwire --help` shows this list too, and `mendwire check --help` explains one command.

| Command | What it does |
| --- | --- |
| <Icon icon="shield-check" /> [`check`](#check) | checks a project, or the software in a container |
| <Icon icon="wrench" /> [`fix`](#fix) | updates what is vulnerable |
| <Icon icon="bot" /> [`triage`](#triage) | asks an agent which vulnerabilities affect the project |
| <Icon icon="plug" /> [`mcp`](#mcp) | answers the questions of another coding agent |
| <Icon icon="sparkles" /> [`models`](#models) | lists and tests AI models |
| <Icon icon="boxes" /> [`run`, `publish`, `digest`](#run) | look after many repositories, usually in a workflow |
| <Icon icon="bell-ring" /> [`news`](#news) | says for which repositories a run is worth it now |
| <Icon icon="message-square" /> [`corrections`](#corrections) | lists the answers of the agent that people corrected |
| <Icon icon="coins" /> [`costs`](#costs-reserve-settle) | shows what the agent cost, and keeps to a limit for each month |
| <Icon icon="database" /> [`memory`](#memory) | keeps what a team of agents learned in a database |
| <Icon icon="key-round" /> [`access`](#access) | shows what Mendwire can reach on GitHub, and what is missing |
| <Icon icon="keyboard" /> [`tui`](#tui) | shows the work in your terminal, and starts the other commands |
| <Icon icon="layout-dashboard" /> [`dashboard`](#dashboard) | shows the work on a page in your browser |
| <Icon icon="gauge" /> [`eval`](#eval) | measures how well the agent answers |
| <Icon icon="settings" /> [`config validate`](#config-validate) | finds mistakes in `mendwire.yml` |
| <Icon icon="package-check" /> `version` | prints the version |

<Note>

`news`, `mcp`, `corrections`, `costs`, and the options `--packages`, `--corrections` and `--allowance` are newer than version 0.3.0. Until the next release, [build Mendwire yourself](./install.md#build-the-newest-version) to use them.

</Note>

Most commands read `mendwire.yml` in the folder where you are. `-c` or `--config` names another file.

## check

```bash
mendwire check [DIR]
```

Checks the project in `DIR`, or here. [Check a project](./check.md) explains the report.

| Option | What it does |
| --- | --- |
| `--fail-on SEVERITY` | the lowest severity that fails the check: `low`, `medium`, `high` or `critical` |
| `--ignore-unfixed` | does not fail for what has no fix yet |
| `--allow-partial` | does not fail when a file or a source could not be read |
| `--baseline DIR` | leaves out what an older version of the project has too |
| `--also NAMES` | also looks for [`secrets`, `workflows`, `infrastructure` and `code`](./check.md#look-for-secrets-and-unsafe-settings) in the project's own files. This needs Docker |
| `--ai` | also lists the providers, models, agents and tool servers that [the project uses](./check.md#see-what-uses-ai) |
| `--rootfs DIR` | checks the software in this container filesystem, and not a project |
| `--trivy-report FILE` | adds what Trivy found |
| `-f`, `--format FORMAT` | what you see: `table`, `json`, `markdown` or `sarif` |
| `-o`, `--output FORMAT=PATH` | also writes a file. You can repeat it |

## fix

```bash
mendwire fix [DIR]
```

Updates what `check` would fail for. [Fix a project](./fix.md) explains what it needs.

| Option | What it does |
| --- | --- |
| `--dry-run` | lists the updates, and changes nothing |
| `--all` | also updates what is below `fail_on` |
| `-p`, `--package NAME` | updates only this package or runtime. You can repeat it |

## triage

```bash
mendwire triage [DIR]
```

An AI model reads the code, and says which vulnerabilities affect the project. This costs money, at most $2 unless you change it. [The AI agent](./agent.md) explains how to choose a model.

| Option | What it does |
| --- | --- |
| `-m`, `--model NAME` | the model to ask, and no other: [the ones that take over](./agent.md#a-model-for-each-job) are left out |
| `--max-cost DOLLARS` | the most it may spend |
| `--id ID` | asks only about this vulnerability. You can repeat it |
| `-p`, `--package NAME` | asks only about this package. You can repeat it |
| `--code` | also asks whether [mistakes in your own code](./what-it-checks.md#let-an-agent-look-at-them) are real. This needs Docker. With `--id`, only about that rule |
| `--access-checks` | also looks for [missing access checks](./what-it-checks.md#missing-access-checks) in your own code. This asks many questions. With `--id access/missing-check`, it asks about nothing else |
| `--team` | lets the agent create [other agents](./team.md) |
| `-f`, `--format FORMAT` | `text` or `json` |
| `--expect FILE` | compares the answers with those in a file, and fails when they differ |
| `--repository NAME` | says which repository of `mendwire.yml` the folder is, to use [what you wrote about it](./memory.md) |
| `--issue NUMBER` | answers a question in an issue of the tracker. For workflows |
| `-o`, `--output DIR` | with `--issue`: the folder for the results |
| `--memory FILE` | with `--issue`: the file that remembers the answers |
| `--allowance TEXT` | with `--issue`: what it may spend of [the month's money](#costs-reserve-settle) |

## mcp

```bash
mendwire mcp [DIR]...
```

Lets [another coding agent](./other-agents.md) on this computer ask about packages and projects. That agent starts the command. It only opens the folders that you name, or the current one, and what is below them. It only reads, and costs nothing.

## models

```bash
mendwire models [SEARCH]
```

Lists the models that can do the work, with prices. It needs no key. `--provider NAME` shows only one provider.

```bash
mendwire models test MODEL
```

Gives a model small jobs with known results. This costs a few cents to a dollar, and never more than `--max-cost DOLLARS`, which is 3 when you leave it out. In versions newer than 0.3.0, Mendwire remembers on this computer which models passed, and warns when you use one that never did.

## run

```bash
mendwire run
```

Checks every repository in `mendwire.yml` and prepares updates. It never writes to GitHub. [Look after many repositories](./setup.md) shows the whole way.

| Option | What it does |
| --- | --- |
| `--repository NAME` | looks only at this repository. You can repeat it, or name several with commas between them |
| `-o`, `--output DIR` | the folder for the results |
| `--summary FILE` | also writes a summary as Markdown |
| `--memory FILE` | remembers what the agent answered, so that you do not pay twice, and which commits Gitleaks has read. When a run is stopped, it also keeps the plan and the changes by the agent for the next one |
| `--corrections FILE` | tells the agent [which answers people corrected](./memory.md#when-an-answer-is-wrong). The file comes from [`mendwire corrections`](#corrections) |
| `--packages FILE` | saves the packages of each repository there for [`mendwire news`](#news). What the file has about other repositories stays |
| `--allowance TEXT` | what the agent may spend of [the month's money](#costs-reserve-settle) |
| `--approve NAME` | allows a job that [waits for a yes](./steer.md#in-a-workflow), such as `repair:acme/shop:next`. You can repeat it |

## news

```bash
mendwire news
```

Compares the packages of the last run with what the sources say now, and names the repositories for which a run is worth it. It asks no model and starts nothing. [Start a run when something happens](./news.md) says what counts, and how a workflow uses it. This command is newer than version 0.3.0.

| Option | What it does |
| --- | --- |
| `--packages FILE` | the file from `mendwire run --packages`. Without it, `mendwire-packages.json` |
| `--told FILE` | remembers the news, so that you hear of each only once. Without it, `mendwire-told.json` |
| `--severity SEVERITY` | from which rating on a new vulnerability counts. Without it, `fail_on` of `mendwire.yml` |
| `--pushes` | a push counts too when it changes a lockfile, or another file that names what a project uses. For private repositories, this needs `MENDWIRE_READ_TOKEN` |
| `--summary FILE` | also writes the news as Markdown |

In a GitHub workflow, the step gets the output `repositories`: the names with commas between them, or nothing without news. The exit code is 2 when something could not be read, also when there is news from the other sources.

## publish

```bash
mendwire publish
```

Opens pull requests and keeps the issues, from the results of `run`. It runs no code of your projects, and never merges.

| Option | What it does |
| --- | --- |
| `-i`, `--input DIR` | the folder with the results |
| `--issue NUMBER` | only answers this issue, from the results of `triage --issue` |
| `--memory DIR` | also writes down which of its pull requests people closed without merging, [and why](./memory-database.md#what-people-decided), for `memory push` |
| `--allowance TEXT` | the same text that `run` got. What it did not spend goes back to [the month's money](#costs-reserve-settle) |

## digest

```bash
mendwire digest
```

Prints what is open, what is late and what was solved in the last week. `--post` writes it into an issue.

## corrections

```bash
mendwire corrections
mendwire corrections --output corrections.json
```

Lists [the answers of the agent that people corrected](./memory.md#when-an-answer-is-wrong) in the issues: what is right, why, who said it, until when it counts, and what the agent had said. Below are the comments that do not count, with the reason. It only reads, and needs [`tracker.repository`](./configuration.md) and a token for its issues.

| Option | Effect |
| --- | --- |
| `--output FILE`, `-o` | also writes those that count to a file, for `mendwire run --corrections` |

It fails when it could not read everything. The file then holds what it could read, and says that something is missing.

## costs reserve settle

```bash
mendwire costs
```

Shows what the agent cost this month and in the last one: for which repository, job and model, the five most expensive jobs, and what the money brought. It reads the issue about the costs that `publish` keeps in the tracker, and changes nothing.

The other two belong to [a limit for each month](./agent.md#a-limit-for-each-month):

```bash
mendwire costs reserve --for run
```

Sets a part of `limits.monthly_usd` aside, and prints a text that `run`, `triage --issue`, `eval` and `publish` take as their allowance. Two runs at the same time can then never spend the same dollar. It needs a token that can write to the tracker, so it belongs in a job of its own, before the one that asks the agent. Without a limit for the month, it needs nothing and allows everything.

| Option | What it does |
| --- | --- |
| `--for NAME` | what the money is for: `run`, `issue`, `eval-weekly`, `eval-monthly` or `eval-change` |

```bash
mendwire costs settle ID DOLLARS
```

Says what a run cost that was stopped before it could say so. `mendwire costs` shows its ID, and your provider knows the amount.

## memory

```bash
mendwire memory pull --output DIR
```

```bash
mendwire memory push --input DIR
```

`pull` gets the facts of a team of agents from [your database](./memory-database.md), and `push` stores new ones. `push` also looks for [facts that repositories share](./memory-database.md#facts-that-repositories-share).

| Option | What it does |
| --- | --- |
| `-o`, `--output DIR` | for `pull`: a new folder for the facts |
| `-i`, `--input DIR` | for `push`: the folder with the facts |
| `--decisions DIR` | for `push`: the folder that `publish --memory` wrote. Without it, the decisions in the database stay as they are |
| `--repository NAME` | only this repository. You can repeat it |
| `--summary FILE` | also writes a summary as Markdown |

## access

```bash
mendwire access
```

Shows what Mendwire can reach from this computer. It changes nothing, and never shows a key. `--json` prints JSON. The exit code is 2 when something is missing.

```bash
mendwire access create-app
```

Creates [a GitHub App of your own](./setup.md#a-github-app-instead-of-tokens). You confirm it on GitHub.

| Option | What it does |
| --- | --- |
| `--org NAME` | makes the app for an organization |
| `--name NAME` | the name of the app, up to 34 characters. Without it, the app is called `mendwire - acme` for the account `acme` |
| `--workflows=false` | leaves out the permission to change workflows, which only [`fix_workflows`](./configuration.md#repairs-of-workflows) needs |
| `--no-browser` | only prints the address of the page |

## tui

```bash
mendwire tui
```

Shows [what Mendwire does](./terminal.md) in your terminal, and starts the other commands with keys. `mendwire ui` is the same. It needs a terminal, so a script gets an error and exit code 2.

| Option | What it does |
| --- | --- |
| `--port NUMBER` | the port of the dashboard when you start it there. `0` takes any free one |
| `--app DIR` | the folder with the built page of the dashboard |

## dashboard

```bash
mendwire dashboard
```

Opens [the dashboard](./dashboard.md) in your browser.

| Option | What it does |
| --- | --- |
| `--port NUMBER` | the port on this computer. `0` takes any free one |
| `--no-browser` | only prints the address |
| `--app DIR` | the folder with the built page |
| `--forget` | deletes [the journal](./dashboard.md#the-journal), and writes no new one |

## eval

These commands belong to [the eval](./eval.md):

| Command | What it does |
| --- | --- |
| `mendwire eval questions DIR` | writes the questions of a project, for people to answer |
| `mendwire eval` | asks the agent, and grades its answers |
| `mendwire eval report` | posts the results, and fails when they are not good enough |

| Option | For | What it does |
| --- | --- | --- |
| `--repository NAME` | `questions` | which repository of `mendwire.yml` the folder is |
| `-o`, `--output` | `questions`, `eval` | the new file with the questions, or the folder for `eval.json` |
| `--run NAME` | `eval` | `weekly`, `monthly` or `change` |
| `--summary FILE` | `eval` | also writes the report as Markdown |
| `--max-cost DOLLARS` | `eval` | the most that this run may spend, 20 when neither you nor `mendwire.yml` say it; newer than version 0.3.0 |
| `--allowance TEXT` | `eval`, `report` | what the eval may spend of [the month's money](#costs-reserve-settle), and for `report` the same text |
| `-i`, `--input DIR` | `report` | the folder with `eval.json` |
| `--pull-request NUMBER` | `report` | comments on this pull request, and makes no issue |

## config validate

```bash
mendwire config validate [FILE]
```

Checks `mendwire.yml`, or another file, and lists every mistake.

## Exit codes

| Code | Means |
| --- | --- |
| `0` | everything is fine |
| `1` | `check` found something that counts, or an update of `fix` did not work |
| `2` | the command could not finish, or something is missing |
