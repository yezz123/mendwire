# Architecture

![The run job reads, matches, triages, updates, tests and repairs. The publish job opens pull requests and issues. A person decides.](architecture.svg)

Mendwire is one program and needs no server and no database. A timed GitHub workflow starts it, the issues keep its state, and a cache file remembers what the agent answered. [How it works](how-it-works.md) follows a run step by step. This page is for people who change Mendwire.

## Two jobs

The `run` job executes code from many strangers and cannot write to GitHub. The `publish` job can write, runs no project code, and trusts none of the results that it gets. [Safety and privacy](safety.md#two-jobs) explains what each of them refuses, and what risk remains. [protect.go](../internal/bundle/protect.go) names the files that no update may change.

## What leaves your machine

[This table](safety.md#what-leaves-your-computer) lists every service and what it receives. A change that asks a new service, or sends more to one, changes that table too.

## The code

All packages are in `internal`. A package uses only its own layer and the ones below it, and a test makes sure of that.

| Layer | Package | Does |
| --- | --- | --- |
| Commands | `cli` | the commands, and the GitHub Action |
| Jobs | `pipeline` | the `run` job: looks after many repositories, and cannot write to GitHub |
| | `news` | compares the packages of the last run with what the sources say now |
| | `publish`, `tracker` | the `publish` job: pull requests, and issues with deadlines and a weekly summary |
| | `dashboard` | shows a person what happened on this computer, and only reads |
| | `tui` | shows the same in a terminal, and starts the commands that a person chooses there |
| | `eval` | the eval: asks the agent about labelled questions in several ways, and grades the answers |
| Steps | `scanner` | runs Trivy, Gitleaks, zizmor and Opengrep in containers |
| | `triage` | asks about findings, checks the proofs and sets the priorities |
| | `fix`, `agent` | make updates, with or without help |
| | `plan` | says which jobs a run has, and what the lead agent may decide about them |
| | `workflow` | repairs unsafe settings in GitHub Actions workflows |
| | `leak` | takes a revoked secret out of the code |
| | `grade` | grades answers against what people labelled |
| | `trial` | tests whether a model is good enough |
| | `ci` | reads what a project's own CI says |
| | `access` | knows which key opens what on GitHub, and what is missing |
| | `bundle`, `proposal` | save the results for the other job, and find the pull requests that exist already |
| Data | `inventory` | reads projects and container filesystems |
| | `source`, `scan` | ask the sources, and merge the answers |
| | `report` | writes tables, JSON, Markdown and SARIF |
| | `aiuse` | lists what a project uses AI for, and judges nothing |
| | `config` | reads `mendwire.yml` |
| | `codemap` | lets Graphify draw a map of the code, and answers questions from it |
| | `memory` | keeps what a [team](team.md#what-it-remembers) learned and what people decided about each repository |
| | `journal` | writes down what the commands do, if a person wants that, and reads it again, also what a workflow wrote |
| | `spend` | counts what models cost, and holds what one command may spend of [the month's money](agent.md#a-limit-for-each-month) |
| | `mcp` | lets [other coding agents](other-agents.md) ask questions; it knows the protocol, and nothing about vulnerabilities |
| | `traces` | sends [the steps of the agents](traces.md) to a service, if a person wants that |
| | `github`, `registry`, `gitx`, `llm` | talk to GitHub, Docker Hub, Git, and models of any provider |
| Basics | `model` | defines what a component, an advisory and a finding are |
| | `version` | compares versions and reads version ranges |
| | `glob`, `marker`, `redact`, `httpx`, `execx` | match paths, keep records in issues, hide credentials, send requests, run programs |
| | `parallel` | does several things at the same time |
| | `steer` | lets the person who started a run say yes to a job, stop it, or tell the lead something |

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
| plan | in `fix`, the update of one package or runtime, everywhere in the project; in the package `plan`, the order in which a run does its jobs |
| visit | the work on one repository in a run |
| job, step | a part of a visit that a lead can move, such as its updates |
| held | a job of an agent that got no yes, or that a person stopped |
| entry | a place where data from outside comes in, and who should be allowed to use it |
| list | in `news`, the packages and the vulnerabilities that the last run found in each repository, or the news that was told since then |
| outcome | what the update achieved |
| proposal | the newest pull request for an update |
| bundle | the results that the `run` job hands to the `publish` job |
| answer | what the agent found out about one vulnerability in one package |
| team | several agents with one job: a lead, and the agents that it creates |
| memory | the agent's answers, and what it could not solve; it only saves money |
| decision | in `memory`: that a person closed a pull request of Mendwire without merging it, and why |
| map | what calls what in a project's code, as far as Graphify can tell |
| journal | what the commands did, one file for each, on this computer or in a workflow; for people, and nothing depends on it |
| baseline | an older version of the project, whose vulnerabilities are left out |

Outside `internal`:

| Folder | Holds |
| --- | --- |
| `cmd/mendwire` | the start of the program |
| `action.yml`, `setup` | the GitHub Actions: one checks a project, the other only installs Mendwire |
| `skills` | the instructions for the agent, and [guides](agent.md#guides) that it opens when it needs them |
| `rules` | what [mistakes in code](what-it-checks.md#mistakes-in-your-own-code) look like: our own rules in `mendwire`, those of GitLab in `gitlab`, and code to test them in `testdata` |
| `team` | the program for [a team of agents](team.md), in TypeScript |
| `dashboard` | the page of [the dashboard](dashboard.md), in TypeScript |
| `examples` | a repository that looks after others, the same with a memory in a database, and a checked docker build |
| `scripts` | what `make` and CI run: tests of the images, of updates and of the memory, and the release |
| `packaging`, `install.sh`, `install.ps1` | what [a release](releasing.md) needs for Homebrew, Chocolatey and the install commands |
