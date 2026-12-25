# Working on Mendwire

This page is for coding agents, and for people who want the short version. [CONTRIBUTING.md](CONTRIBUTING.md) is the guide for people.

Mendwire looks after the security of projects. It finds known vulnerabilities, updates what is vulnerable, runs the tests and opens pull requests. With other tools, it also looks for secrets, unsafe workflows and mistakes in the code. It is one Go program without a server. Two parts are optional and written in TypeScript for Bun: the team of agents in `team`, and the page of the dashboard in `dashboard`.

## Skills

Read the skill before you work in its area. Each one is a short file in `.agents/skills`. The folder `.claude/skills` links to the same files.

| Skill | Read it before you |
| --- | --- |
| [testing](.agents/skills/testing/SKILL.md) | write a test, or choose which checks to run |
| [add-lockfile](.agents/skills/add-lockfile/SKILL.md) | read or update another dependency file |
| [trust-boundaries](.agents/skills/trust-boundaries/SKILL.md) | touch tokens, results of a run, programs that Mendwire starts, or text from strangers |
| [agents-and-models](.agents/skills/agents-and-models/SKILL.md) | change triage, repairs, providers, the team or the instructions in `skills` |
| [dashboard](.agents/skills/dashboard/SKILL.md) | change the page or what it shows |
| [write-docs](.agents/skills/write-docs/SKILL.md) | write anything that people read, also messages of the program |
| [pull-request](.agents/skills/pull-request/SKILL.md) | commit, push or open a pull request |

The folder `skills` at the top is something else. It is part of the product, and tells the agent inside Mendwire what to do.

## Commands

| Command | Does |
| --- | --- |
| `make build` | builds `bin/mendwire` |
| `make test` | runs `go vet` and all Go tests with the race detector |
| `go test ./internal/fix -run TestName` | runs one test |
| `make lint` | runs every linter; needs Docker |
| `make test-team` | tests the team; needs Bun |
| `make test-dashboard` | tests the page; needs Bun |
| `make help` | lists all the others |

## Where things are

[The architecture](docs/architecture.md#the-code) says what each package does, and explains the words in the code. Start there. A package uses only its own layer and the ones below it. `internal/layers_test.go` reads that table and fails when the code does not match, so a new package needs a row.

## Rules that always hold

1. **The job that runs code of a project cannot write to GitHub.** `run` has a read token. `publish` can write, runs nothing from a project, and checks the results of `run` as if a stranger had made them.
2. **Nothing unread stays silent.** When a file or a source cannot be read, the result says so. A check that is wrongly clean is the worst bug that Mendwire can have.
3. **Rules are in the code, not in a prompt.** Mendwire checks each proof, sets the priority, limits the cost and protects files. A model can only suggest.
4. **Any provider works.** Every feature with a model has to work through LLM Gateway, a provider of the user's own, and a local server. Claude Code is one way to run a model, and never the only one. When something cannot work there, the program and the docs say so.
5. **Data from outside has a limit.** Lockfiles, feeds, answers of models and pages of GitHub can be huge, broken or hostile.
6. **A key goes only to its own service.** It never reaches a log, an error, a report, the journal, the page or a program that Mendwire starts for a project.

## Code

- Look for a helper before you write one: `execx` runs programs, `httpx` sends requests, `gitx` runs Git, `redact` hides credentials.
- Prefer the smallest change that solves the problem, and the standard library to a new module.
- A comment says why, or what surprises. It does not repeat the code.
- `gofumpt` and `goimports` format the code. A `//nolint` names its linter and gives the reason.
- An error says what went wrong, and what a person can do about it.

## This repository is public

- No secrets, tokens, email addresses or names of private projects. This includes tests, pictures, commits and pull requests.
- Examples use invented names, such as `acme/shop`.
- Report a vulnerability in Mendwire [in private](SECURITY.md), never in an issue or a pull request.

## Before you finish

1. Run the checks that fit the change. The skill `testing` has a table.
2. Say which ones you ran and what they showed. Say it as well when you left one out.
3. Never push to `main`, publish a release or merge, unless a maintainer asked for exactly that. [Releases](docs/releasing.md) says how a release works.
