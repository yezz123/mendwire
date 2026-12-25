---
name: trust-boundaries
description: What Mendwire trusts and what it does not, and how to keep it that way. Use when a change touches tokens or keys, the results that go from run to publish, a program that Mendwire starts, files that it may change, a workflow, or any text or file from outside.
---

# Trust boundaries

Mendwire installs and tests projects, and that runs code of many strangers. Assume that this code is hostile, and that it knows how Mendwire works. [Safety and privacy](../../../docs/safety.md#two-jobs) explains the design. This page says what it means for a change.

## Who may do what

| | Runs code of a project | Can write to GitHub |
| --- | --- | --- |
| `run`: `internal/pipeline` and what it uses | yes | no |
| `publish`: `internal/publish`, `internal/tracker` | **never** | yes |
| the agent: `internal/agent`, `team` | no; it only reads and edits files | no |
| `mendwire memory`, with the address of the database | no | no |

Only a bundle goes from `run` to `publish`. `internal/layers_test.go` fails when `publish` or `tracker` uses a package that runs project code. Do not get around it by moving code to another package.

## Rules

**Results of a run.** A stranger may have written the bundle.
- `publish` takes the list of repositories and the mode from the configuration, never from the bundle.
- Each new field in the bundle needs a check in `publish` or in `internal/bundle`: its size, its form, and whether it fits the configuration.
- Text from a bundle ends up in titles, commits and issues. Titles and commits can hold commands for GitHub, such as `[skip ci]`, and texts can mention people or close issues.

**The journal of a workflow.** The job that writes it also runs project code. The dashboard shows what is in there, and nothing acts on it. Mendwire writes it only in a private repository.

**Protected files.** `internal/bundle/protect.go` lists files that no update may touch, because they take effect before anybody reads the change. When a CI service, an editor, an agent or a package manager gets a new file of that kind, add it. Names only leave the list for a very good reason.

**Programs.** Start them with `internal/execx`. It gives them a small list of variables, a time limit and limited output. To pass a key, name it in `Env` of that one command, and only when the program belongs to the service that the key is for. Arguments are visible to every other program on the computer, so nothing secret goes there.

**Package managers.** Install scripts and plugins stay off during an update. The project's own tests run only in `run`.

**Files of a project.** Open them through `os.Root`, so that a link cannot lead out of the folder. A `mendwire.yml` that Mendwire only found in a project may belong to a stranger: it cannot name a provider, add a second model, turn on the team or raise the cost limit.

**Text from outside.** Advisories, issues, code, logs and answers of a model may hold orders for an agent. They go to a model as data. What comes back is checked in code before it counts.

**Questions of other agents.** `mendwire mcp` answers an agent that a text may have tricked. It opens only the folders that a person allowed, changes nothing, starts no program but Git, and asks no model. A text from outside gets its own field, and never goes into `answer`.

**Secrets.** A key goes only to its own service. Text that may repeat one goes through `internal/redact` before it reaches a log, an error, an issue, the journal or a model.

**Workflows.** Use the full commit of an action, with its version as a comment. Give each job only the permissions that it needs. Set `persist-credentials: false` for a checkout. Never check out code of a pull request in a job that has secrets or can write. People copy the files in `examples`, so the same goes for them.

## Before you finish

1. Say to yourself what a hostile project, advisory or model could now do that it could not do before.
2. Write a test in which somebody tries exactly that, and in which Mendwire refuses.
3. Change [safety and privacy](../../../docs/safety.md) when the change moves a boundary, or sends something to another service.
4. Name the change in the pull request under "To know before merging".

You found a hole that is already there? Do not open an issue or a pull request with the details. [The security policy](../../../SECURITY.md) says how to report it.
