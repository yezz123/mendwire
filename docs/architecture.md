# Architecture

![The run job reads, matches, triages, updates, tests and repairs. The publish job opens pull requests and issues. A person decides.](architecture.svg)

Mendwire is one program and needs no server and no database. A timed GitHub workflow starts it, the issues keep its state, and a cache file remembers what the agent answered. [How it works](how-it-works.md) follows a run step by step.

## Two jobs

Installing and testing a project runs code from many strangers. The design assumes that this code may be hostile.

| | `run` | `publish` |
| --- | --- | --- |
| Runs project code | yes | no |
| Can write to GitHub | no | yes |
| Input | your repositories | the saved results, checked as untrusted |

`publish` takes the list of repositories and the mode from the configuration, not from the results. It commits through GitHub's API, so nothing from the project runs there either.

It refuses all results when they list a repository twice, name a tool that Mendwire does not run, or are too large: 256 MB for the list, and 32 MB for each change. It refuses a change that adds a link, a submodule or an executable file, that turns a link into a file, or that touches a **protected file**. Updates hardly ever need one of those, and each could take effect before anybody has read the change:

- files of CI services, Git hooks, editors and agents
- settings of Git and of package managers, such as `.npmrc`
- `CODEOWNERS` and Mendwire's own configuration

[protect.go](../internal/bundle/protect.go) has all names. `run` leaves an update of such a file to a person, and its summary says so.

It also refuses an update when its package, version or vulnerability is more than one plain word. GitHub finds commands in titles and commit messages: `[skip ci]` would stop the project's own checks.

The agent can read and edit files in the checkout, and for triage only read. It has no shell, no network tools and no GitHub token. A text that tries to trick it can only change an answer: the proof is checked, the priority follows fixed rules, and nothing gets closed or merged.

The label `triage` works in two jobs as well: one asks the agent, the other writes the comment.

A [team of agents](team.md) can keep what it learned in [a database](memory-database.md). That takes two jobs more, one before `run` and one after it, with the same idea: the job with project code never gets the address of the database, and what it hands over is checked as untrusted. The jobs with the address run no project code, and cannot write to GitHub.

**What remains:** the tests run in the same job as the read token and the agent's key, and hostile code could look for them. Mendwire stops what a test leaves running, except on Windows, and never uses the token in a folder where tests ran, but hostile code can hide from that. So this token must only read, and the key needs a low spending limit. The write token may reach more, because `publish` runs no project code. Read every pull request before you merge it, above all changes by the agent.

## What leaves your machine

| Service | Receives |
| --- | --- |
| OSV.dev | names and versions of packages and runtimes, except `private_packages` |
| GitHub | which advisories, repositories and pull requests are read |
| Cloudflare Radar, CISA, epss.empiricalsecurity.com | nothing about you: public pages and files are downloaded whole |
| cveawg.mitre.org | which CVE records are read: those of urgent threats to the runtimes you use |
| Docker Hub | the image tags that an update would use |
| Package registries | what the package managers send during an update. Set `GOPRIVATE` for private Go modules, or Go asks public servers about them |
| ghcr.io | nothing about you: the images of the other tools and Trivy's list, if you turn them on |
| Whoever runs your [model](agent.md): Anthropic, LLM Gateway and the provider behind it, or your own | the files the agent reads and [what you wrote down for it](memory.md), and only when it is on. With [a team](team.md), also the facts it learned about the project |
| Your own [database](memory-database.md), if you set one up | the facts that a team learned, with the names of the repositories and files |

## The code

All packages are in `internal`. A package uses only its own layer and the ones below it, and a test makes sure of that.

| Layer | Package | Does |
| --- | --- | --- |
| Commands | `cli` | the commands, and the GitHub Action |
| Jobs | `pipeline` | the `run` job: looks after many repositories, and cannot write to GitHub |
| | `publish`, `tracker` | the `publish` job: pull requests, and issues with deadlines and a weekly summary |
| | `dashboard` | shows a person what happened on this computer, and only reads |
| | `tui` | shows the same in a terminal, and starts the commands that a person chooses there |
| | `eval` | the eval: asks the agent about labelled questions in several ways, and grades the answers |
| Steps | `scanner` | runs Trivy, Gitleaks and zizmor |
| | `triage` | asks about findings, checks the proofs and sets the priorities |
| | `fix`, `agent` | make updates, with or without help |
| | `grade` | grades answers against what people labelled |
| | `trial` | tests whether a model is good enough |
| | `ci` | reads what a project's own CI says |
| | `access` | knows which key opens what on GitHub, and what is missing |
| | `bundle`, `proposal` | save the results for the other job, and find the pull requests that exist already |
| Data | `inventory` | reads projects and container filesystems |
| | `source`, `scan` | ask the sources, and merge the answers |
| | `report` | writes tables, JSON, Markdown and SARIF |
| | `config` | reads `mendwire.yml` |
| | `codemap` | lets Graphify draw a map of the code, and answers questions from it |
| | `memory` | keeps what a [team](team.md#what-it-remembers) learned about each repository |
| | `journal` | writes down what happens on this computer, if a person wants that |
| | `github`, `registry`, `gitx`, `llm` | talk to GitHub, Docker Hub, Git, and models of any provider |
| Basics | `model` | defines what a component, an advisory and a finding are |
| | `version` | compares versions and reads version ranges |
| | `glob`, `marker`, `redact`, `httpx`, `execx` | match paths, keep records in issues, hide credentials, send requests, run programs |
| | `parallel` | does several things at the same time |

`githubtest` is a GitHub for tests, and `gittest` makes repositories for them.

### Where to start

1. `check` in `cli/check.go` is the shortest way through: `inventory.Project` lists what a project uses, `scan.Engine` asks the sources, and `report` writes the result.
2. `fix.Plans` turns findings into updates. `fix.Fixer` makes one, and scans again.
3. `pipeline.Pipeline` does all of this for each repository, runs the tests and saves a bundle.
4. `publish.Publisher` and `tracker.Tracker` read the bundle and write to GitHub.

### Words in the code

| Word | Means |
| --- | --- |
| component | one thing that a project uses, at one version, in one place |
| advisory | what is known about one vulnerability |
| finding | a component with an advisory that affects it |
| notice | something a person should look at; it never fails a check |
| problem | something that could not be read, so the check is incomplete |
| weakness | a problem in the project's own files, such as a leaked secret |
| plan | the update of one package or runtime, everywhere in the project |
| outcome | what the update achieved |
| proposal | the newest pull request for an update |
| bundle | the results that the `run` job hands to the `publish` job |
| answer | what the agent found out about one vulnerability in one package |
| team | several agents with one job: a lead, and the helpers that it asks for |
| memory | the agent's answers, and what it could not solve; it only saves money |
| map | what calls what in a project's code, as far as Graphify can tell |
| journal | what the commands on this computer did, one file for each; for people, and nothing depends on it |
| baseline | an older version of the project, whose vulnerabilities are left out |

Outside `internal`:

| Folder | Holds |
| --- | --- |
| `cmd/mendwire` | the start of the program |
| `action.yml`, `setup` | the GitHub Actions: one checks a project, the other only installs Mendwire |
| `skills` | the instructions for the agent |
| `team` | the program for [a team of agents](team.md), in TypeScript |
| `dashboard` | the page of [the dashboard](dashboard.md), in TypeScript |
| `examples` | a repository that looks after others, the same with a memory in a database, and a checked docker build |
| `scripts` | what `make` and CI run: tests of the images, of updates and of the memory, and the release |
| `packaging`, `install.sh`, `install.ps1` | what [a release](releasing.md) needs for Homebrew, Chocolatey and the install commands |
