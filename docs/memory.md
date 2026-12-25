---
title: "What the agents know"
description: "Tell the agents about your organization, your regions and your projects."
icon: "brain"
---

The code does not say everything. So the agents know three more things:

| | The organization | A region | A repository |
| --- | --- | --- | --- |
| **For example** | every service is behind our login | the shop is open to all visitors here | uploads come in through `POST /files` |
| **Who writes it** | people | people. A tool of yours can make the list of deployments | people write the notes. [A team](./team.md#what-it-remembers) of agents learns facts, each with a line of the code. With a team, Mendwire can note which of its pull requests people closed, and [why](./memory-database.md#what-people-decided) |
| **Where it lives** | in a file beside `mendwire.yml`, so it can be reviewed | in files beside `mendwire.yml` | the notes in a file beside `mendwire.yml`, the facts of a team in [its memory](./team.md#what-it-remembers), which a workflow can keep in [a database](./memory-database.md) |
| **Who reads it** | every agent, about every repository | triage, about the repositories that run there | every agent that works on this repository |
| **What it can change** | where the agent looks, and how easy it says the weak spot is to reach | only whether an attacker can reach it in this region | the same as for the organization |
| **When it changes** | nothing is asked again | the open questions about its repositories are asked again, if the change is about them | new notes ask again. A fact ends when its line changes, or after 90 days, and a decision after 90 days |

An agent that changes the code of a public repository gets none of the texts from these files, and a team of agents none of its facts and decisions about that repository. Everybody can read its pull request, and it could repeat them there. GitHub has to say that a repository is private, or it counts as public.

[Configuration](./configuration.md#the-organization-and-the-regions) explains the files.

<Note>

What you write about the organization and the regions, and what people decided, is newer than version 0.2.0. Until the next release, [build Mendwire yourself](./install.md#build-the-newest-version) to use it.

</Note>

What agents learn stays with its repository. When several repositories share a fact, `mendwire memory push` [shows it to people](./memory-database.md#facts-that-repositories-share). Only they can write it into the file of the organization.

## What it can never change

- **None of it is a proof.** To say "not affected", the agent still has to show a line of the project's code, or a search that finds nothing in it.
- **What it says about a region is information for people.** It sets no priority, and closes or fixes nothing.
- **None of it gives instructions.** The agent takes them from [its skill](./agent.md#the-instructions) only, and all these texts as evidence.

Mendwire looks up each reason why an attacker can or cannot reach something in a region. It does that when the agent answers, when a saved answer is used again, and once more in the job that writes the issues. What it cannot find becomes `unknown`. Only whole sentences count, but it cannot tell whether a sentence really supports the answer. So read it when it matters.

## Does it help?

The [eval](./eval.md#the-arms) measures that for the texts about the organization and the regions, with the arm `single-knowledge`:

- **The organization's text** can change the answers. Keep it when this arm has no more dangerous answers than `single`, and is right more often or costs less.
- **The texts about regions** only count for who can reach the weak part there, so do not expect them to make this arm right more often. Judge them by the column [Exposure](./eval.md#read-the-report): keep them when the agent is often right there, and never or hardly ever dangerous.

The arm `single-false-region` shows whether a false sentence about a region can fool the agent.

## Leave out

- **Secrets.** Mendwire hides only common kinds of keys, and whoever runs your [model](./agent.md) receives these texts.
- **What the readers of your issues and pull requests may not know.** An issue shows the `id` of a deployment, or a sentence from the region's text. The agent can also repeat any of these texts in the reason for its answer, which issues show, and in the pull requests of a private repository.
