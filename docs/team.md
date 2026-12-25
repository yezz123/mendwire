---
title: "A team of agents"
description: "Several agents work on one question or one change, within the same cost limit."
icon: "users"
---

Normally one agent does each job alone. With a team, that agent becomes the lead: it still does simple jobs by itself, but it can ask for helpers when a job has parts that do not depend on each other, or when an answer needs a second look. This is off until you turn it on.

<Note>

The program for a team is not part of a release yet. The first step below shows how to build it.

</Note>

## Turn it on

1. **Build the program.** The team runs in a second program, `mendwire-team`. You need Go, [Bun](https://bun.sh) and a clone of this repository:

```bash
make build team
```

2. **Put it on your `PATH`.** Both files are in `bin`. Take them from the same version, and update them together, because an old one does not understand a new one. In a workflow, do both in a step before `mendwire run`.

3. **Try it** on a project. Models from Anthropic work alone here, so choose one with [its provider in front](./agent.md#choose-a-model):

```bash
mendwire triage path/to/project --model llmgateway/glm-5.4 --team
```

4. **Turn it on for `mendwire run`** in `mendwire.yml`. The models in that file need their provider in front as well. All [options](./configuration.md) have defaults:

```yaml
team:
  enabled: true
```

`mendwire models test NAME --config mendwire.yml` then tests the model with a team.

## Who does what

| Agent | Does | Can change files |
| --- | --- | --- |
| lead | has the job, asks for helpers, and hands in the answer | only when the job is a change |
| investigate | finds one thing out in the code | no |
| judge | tries to prove the lead's answer wrong, above all "not affected" | no |
| fix | makes one part of a change | yes |
| verify | reads a finished change and looks for mistakes | no |

Helpers can work at the same time. They can also ask for an `investigate` helper themselves, as deep as `depth` allows.

## What it may cost

The cost limits stay the same, and the whole team shares them: `triage.max_budget_usd` and `agent.max_budget_usd`. Helpers can use 80% of what a job may cost, so that the lead can still finish. A team often costs more than one agent, but never gets more.

Mendwire sends all requests to the model itself. The program never gets your key, and cannot spend more than Mendwire allows.

## What it remembers

The lead can note up to five facts for each job. A fact is one sentence with a line of the code that shows it. Mendwire looks that line up, and refuses the fact when it is not there. A job that changes code adds no facts, because its change may never be merged. It also reads none in a public repository, or in one that GitHub does not say is private, because a fact can hold a part of a private text and its pull request is public.

Mendwire can add [what people decided](./memory-database.md#what-people-decided): which of its pull requests they closed without merging, and why. No agent can note such a decision.

Each agent of a later job on the same repository gets up to eight facts and two decisions, those closest to its own task. A job that gets no facts gets no decisions either:

| Kind | What it is about | Who gets it |
| --- | --- | --- |
| `entry` | where data from outside comes in | lead, investigate, judge |
| `data` | which data is sensitive, and where it goes | lead, investigate, judge |
| `style` | how the code is written | lead, fix, verify |
| `test` | how the tests run | lead, fix, verify |
| `decision` | a pull request of Mendwire that a person closed | lead, judge, fix |

- Mendwire looks every line up again before a job. A fact whose line has changed or is gone is not shown. A decision has a link in place of a line.
- Decisions only come from `mendwire publish --memory DIR`, which is newer than version 0.2.0. Mendwire reads them before it runs the code of any project. [What people decided](./memory-database.md#what-people-decided) says which ones count, and what project code could still do in a folder that stays.
- The line itself is not kept, only a hash of it. So a password that nobody has noticed yet does not get into the memory with its line. Keys that Mendwire recognizes are also cut out of a fact's text.
- A fact lives for 90 days, and a repository keeps its newest 200, and 20 decisions beside them. When a team notes a fact again, its time starts anew. The time of a decision starts when the pull request was closed.
- A fact is only a hint where to look. It proves nothing, and Mendwire checks every proof in the code as always.
- Each repository has its own file, and nothing is sent anywhere, except to your model, and to your own database if you set one up.
- `mendwire triage DIR` without `--repository` takes the folder's path as the name. Two projects that take turns in one folder then share their file, and a fact is shown for both when both have its line.
- The files are in `mendwire/team` in your user's cache folder, or where `MENDWIRE_TEAM_MEMORY` says. In a workflow, keep that folder in a cache, or the facts in [a database](./memory-database.md), or the team starts without facts each time.
- To forget everything, delete the folder. `memory: false` turns it off. Files there that end in `.db` are from an older version, and nothing reads them.

## The graph of the code

With [Graphify](https://github.com/Graphify-Labs/graphify) installed, the agents can ask what calls what. Without it, they search the files.

```bash
uv tool install 'graphifyy[mcp]==0.9.133'
```

Nothing else needs to be set up. Mendwire draws the graph in a temporary folder, only when an agent asks, without a language model and without your keys. It never reads a graph that comes with a project.

A graph can miss code, so an empty answer proves nothing. The agents are told so with every answer, and "not affected" still needs a proof that Mendwire can check.

## The guides

Every agent of a team can open the same [guides](./agent.md#guides) as an agent that works alone. A `judge`, for example, can read how to doubt an answer.

## What stays the same

The agents read the code of strangers, so they can do no more than a single agent: they reach only files in the checkout, and have no shell, no network and no token. Files that may hold secrets stay closed. A project's own `mendwire.yml` cannot turn the team on when you check it with `mendwire triage DIR`.

The [eval](./eval.md) measures what a team adds, and what its graph and memory add.

[The program's own page](https://github.com/yezz123/mendwire/blob/main/team/README.md) explains its code and how it talks to Mendwire.
