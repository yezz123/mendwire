---
title: "A team of agents"
description: "Several agents work on one question or one change, within the same cost limit."
icon: "users"
---

Normally one agent does each job alone. With a team, that agent becomes the lead: you give it the job, and it decides how to do it. It still does simple jobs by itself. For the others, it creates the agents that it needs, tells each one who it is and what to do, and asks them again when something is missing. This is off until you turn it on.

## Turn it on

1. **Install the program.** The team runs in a second program, `mendwire-team`. It takes 70 to 100 MB, so it does not come with Mendwire unless you ask for it:

| You use | Do this |
| --- | --- |
| Homebrew | `brew install yezz123/tap/mendwire yezz123/tap/mendwire-team` |
| `install.sh` or `install.ps1` | set `MENDWIRE_TEAM` to `1`, [as here](./install.md#with-a-team-of-agents) |
| a workflow on GitHub | give [`yezz123/mendwire/setup`](./action.md#run-other-commands) the input `team: "true"` |
| something else, also Chocolatey | download the file that starts with `mendwire-team` from [the release](https://github.com/yezz123/mendwire/releases) of your Mendwire, and put the program in it on your `PATH` |

2. **Update both together.** Programs from different releases may not understand each other, and then the work stops with a message that says so. The scripts always update both. With Homebrew, `brew upgrade mendwire mendwire-team` does.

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

5. **Give the others a cheaper model,** if you want. The lead keeps its own:

```yaml
team:
  helpers_model: llmgateway/small-model
```

This is newer than version 0.3.0. [A model for each job](./agent.md#a-model-for-each-job) explains it.

### Build both yourself

You need Go, [Bun](https://bun.sh) and a clone of this repository. Both programs are then in `bin`:

```bash
make build team
```

Mendwire looks for `mendwire-team` on your `PATH`. This puts both on it, until you close the window:

```bash
export PATH="$PWD/bin:$PATH"
```

There is no program for Linux with musl, such as Alpine, and none in the Docker images. On Alpine, the same command makes one that works there.

## Who does what

| Agent | Does | Can change files |
| --- | --- | --- |
| lead | has the job, creates other agents, and hands in the answer | only when the job is a change |
| every other agent | what the one that created it asks for | only when the job is a change, and the one that created it can and allows it |

Nobody prepares the other agents. The lead writes for each one:

- **who it is**, such as somebody who knows a framework well
- **what to do**, what is already known, and where to look
- **whether it starts from a text that is there.** `investigate` finds one thing out in the code, and `judge` tries to prove an answer wrong, above all "not affected". For a change, `fix` makes one part of it, and `verify` looks for mistakes.

Agents that are created in the same turn work at the same time. They can create agents of their own. An agent stays until the job is done, so the one that created it can ask it again, and it still knows what it read.

## How many there are

There is no limit, neither for the number of agents nor for their levels. These end the work instead:

- **the money** for the job, which all of them share
- **the time**: `triage.timeout` or `agent.timeout`. After 80% of it, no other agent starts a new request, so that the lead has time to answer. A request that is already running goes on.
- **60 turns for each agent,** also when it is asked again. After that, only a new agent can go on with its work. With no money to count, for example with a model on your own computer, only this and the time are left.

You can still set limits. [`team.helpers`](./configuration.md) is the most agents for one job, and `team.depth` the most levels. `team.parallel` says how many requests to the model run at the same time. The others wait.

## What it may cost

The cost limits stay the same, and the whole team shares them: `triage.max_budget_usd` and `agent.max_budget_usd`. The agents that the lead creates can use 80% of what a job may cost, so that the lead can still finish. One question of the triage gets at most `triage.max_question_usd` for all its attempts, which is $1 unless you change it. The last request can go a little over that. A team often costs more than one agent, but never gets more.

Mendwire sends all requests to the model itself. The program never gets your key, and cannot spend more than Mendwire allows.

## What it remembers

The lead can note up to five facts for each job. A fact is one sentence with a line of the code that shows it. Mendwire looks that line up, and refuses the fact when it is not there. A job that changes code adds no facts, because its change may never be merged. It also reads none in a public repository, or in one that GitHub does not say is private, because a fact can hold a part of a private text and its pull request is public.

Mendwire can add [what people decided](./memory-database.md#what-people-decided): which of its pull requests they closed without merging, and why. No agent can note such a decision.

[A second look](./how-it-works.md#a-second-agent-doubts-each-answer), if you turn it on, gets no facts, because they can be from the team whose answer it doubts. Each agent of any other later job on the same repository gets up to eight facts and two decisions, those closest to its own task. A job that gets no facts gets no decisions either:

| Kind | What it is about |
| --- | --- |
| `entry` | where data from outside comes in |
| `data` | which data is sensitive, and where it goes |
| `style` | how the code is written |
| `test` | how the tests run |
| `decision` | a pull request of Mendwire that a person closed |

- Mendwire looks every line up again before a job. A fact whose line has changed or is gone is not shown. A decision has a link in place of a line.
- Decisions only come from `mendwire publish --memory DIR`. Mendwire reads them before it runs the code of any project. [What people decided](./memory-database.md#what-people-decided) says which ones count, and what project code could still do in a folder that stays.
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

Every agent of a team can open the same [guides](./agent.md#guides) as an agent that works alone. One that tries to prove an answer wrong, for example, can read how to doubt it.

## What stays the same

The agents read the code of strangers, so they can do no more than a single agent: they reach only files in the checkout, and have no shell, no network and no token. Files that may hold secrets stay closed. A project's own `mendwire.yml` cannot turn the team on when you check it with `mendwire triage DIR`.

The [eval](./eval.md) measures what a team adds, and what its graph and memory add.

[The program's own page](https://github.com/yezz123/mendwire/blob/main/team/README.md) explains its code and how it talks to Mendwire.
