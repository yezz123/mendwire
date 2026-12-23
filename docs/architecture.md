# Architecture

![The run job reads, matches, triages, updates, tests and repairs. The publish job opens pull requests and issues. A person decides.](architecture.svg)

Mendwire is one program without a server or a database. A timed GitHub workflow starts it, the issues keep its state, and a cache file remembers what the agent answered. [How it works](how-it-works.md) follows a run step by step.

## Two jobs

Installing and testing a project runs code from many strangers. The design assumes that this code may be hostile.

| | `run` | `publish` |
| --- | --- | --- |
| Runs project code | yes | no |
| Can write to GitHub | no | yes |
| Input | your repositories | the saved results, checked as untrusted |

`publish` takes the list of repositories and the mode from the configuration, not from the results. It refuses changes to workflows, Git settings, agent instructions, `CODEOWNERS` and Mendwire's own configuration, and it refuses links and new executable files. It commits through GitHub's API, so nothing from the project runs there either.

The agent can only read and edit files in the checkout. For triage it can only read. Models from Anthropic run in Claude Code. All others get a few tools from Mendwire, which keep files like `.env` closed, hide common kinds of keys, and refuse links and protected files. It has no shell, no network tools and no GitHub token. Advisories, logs and code can contain text that is meant to trick it. The prompt says so, but the protection is that such a text can only change an answer: the proof is checked, the priority follows fixed rules, and nothing gets closed or merged.

The label `triage` works in two jobs as well: `triage --issue` reads and asks the agent, and `publish --issue` writes the comment.

**What remains:** the project's tests run in the same job as the read token and the agent's key. Mendwire does not pass these on, but hostile code on the same machine could look for them. So use a token that can only read, and a key with a low spending limit. And read every pull request before you merge it, above all changes by the agent.

## What leaves your machine

| Service | Receives |
| --- | --- |
| OSV.dev | names and versions of packages and runtimes, except `private_packages` |
| GitHub | which advisories, repositories and pull requests are read |
| Cloudflare Radar, cveawg.mitre.org, CISA, epss.empiricalsecurity.com | nothing about you: public pages and files are downloaded whole |
| Docker Hub | the image tags that an update would use |
| Package registries | what the package managers send during an update |
| ghcr.io | nothing about you: the images of the other tools and Trivy's list, if you turn them on |
| Whoever runs your [model](agent.md): Anthropic, LLM Gateway and the provider behind it, or your own | the files the agent reads, and only when it is on |

## The code

| Package | Does |
| --- | --- |
| `internal/inventory` | reads projects and container filesystems |
| `internal/source`, `internal/scan` | ask the sources, and merge the answers |
| `internal/scanner` | runs Trivy, Gitleaks and zizmor |
| `internal/version` | compares versions and reads version ranges |
| `internal/report` | writes tables, JSON, Markdown and SARIF |
| `internal/triage` | asks about findings, checks the proofs and sets the priorities |
| `internal/fix`, `internal/agent` | make updates, with or without help |
| `skills` | the instructions for the agent |
| `internal/llm`, `internal/trial` | talk to models of any provider, and test whether they are good enough |
| `internal/pipeline`, `internal/bundle` | handle many repositories, and save the results |
| `internal/proposal`, `internal/publish` | find, open and update pull requests |
| `internal/ci` | reads what a project's own CI says |
| `internal/tracker` | keeps the issues, the deadlines and the weekly summary |
| `internal/cli` | the commands |

Outside `internal`:

| Folder | Holds |
| --- | --- |
| `action.yml`, `setup` | the GitHub Actions: one checks a project, the other only installs Mendwire |
| `examples` | a repository that looks after others, and a checked docker build |
| `packaging`, `install.sh`, `install.ps1` | what [a release](releasing.md) needs for Homebrew, Chocolatey and the install commands |
