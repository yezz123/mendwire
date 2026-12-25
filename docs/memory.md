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

They also know [the answers that you corrected](#when-an-answer-is-wrong).

What agents learn stays with its repository. When several repositories share a fact, `mendwire memory push` [shows it to people](./memory-database.md#facts-that-repositories-share). Only they can write it into the file of the organization.

## When an answer is wrong

<Note>

This is newer than version 0.3.0. Until the next release, [build Mendwire yourself](./install.md#build-the-newest-version) to use it.

</Note>

Write a comment under the issue of Mendwire that shows the answer. The first line says what is right, and the lines below say why:

```text
/correct affected
The upload page opens every archive that a visitor sends.
```

The other answer is `/correct not affected`. When the issue is about several projects, name the one that you mean: `/correct affected in acme/shop`.

| | |
| --- | --- |
| **Who can do it** | people who may change the repository with the issues. Mendwire asks GitHub about each of them. What others write does not count, and neither does what an app or a bot writes |
| **Who hears it** | the agent, with or without a team, in the next run. It gets the reason, what it had said before, and at most five corrections for each question: first those about the same package in this project, then those about the same vulnerability in another project, without its name |
| **What is asked again** | the questions about this package in this project. A correction from another project only helps with questions that are asked anyway, so that one comment does not cost money everywhere |
| **How long it counts** | 180 days after you wrote or changed the comment. A newer one about the same vulnerability and project takes its place |
| **How to take it back** | delete the comment |

**A correction is a hint and no proof.** The agent still has to show a line of the code, or a search that finds nothing. But it can only make Mendwire more careful:

- After `affected`, no agent can say "not affected" about this vulnerability in this project. Mendwire turns such an answer into "not sure", and it does not lower the priority.
- After `not affected`, nothing closes and no priority changes by itself. To accept the vulnerability, add it to [`ignore`](./configuration.md), as [before](./how-it-works.md#what-you-decide).

The issue lists the corrections that count. It also says what is wrong with a comment of somebody who may correct, such as a missing reason. Leave secrets out: Mendwire hides only common kinds of keys. The reason is cut after 500 characters.

`mendwire corrections` shows all of them, also those that do not count.

### Add it to your workflow

The job `run` executes code of your projects, so it must not be able to read your issues. A small job of its own reads the corrections before it. Add this one to [the workflow](./setup.md):

```yaml
  corrections:
    if: github.event.schedule != '41 6 * * 1'
    runs-on: ubuntu-latest
    timeout-minutes: 10
    permissions:
      contents: read
      issues: read
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - uses: yezz123/mendwire/setup@v0.3.0
      - name: Read what people corrected
        env:
          GITHUB_TOKEN: ${{ github.token }}
        run: mendwire corrections --output "$RUNNER_TEMP/corrections.json"
      - uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2
        if: ${{ !cancelled() }}
        with:
          name: mendwire-corrections
          path: ${{ runner.temp }}/corrections.json
          retention-days: 1
```

In all its `setup@` lines, name a release that has the command. Then change the job `run`. It waits for the new job, and also starts when that one failed:

```yaml
  run:
    needs: corrections
    if: ${{ !cancelled() && github.event.schedule != '41 6 * * 1' }}
```

Before the step that checks the repositories, get the file:

```yaml
      - uses: actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8.0.2
        continue-on-error: true
        with:
          name: mendwire-corrections
          path: ${{ runner.temp }}/corrections
```

And add `--corrections "$RUNNER_TEMP/corrections/corrections.json"` to `mendwire run`. When the file is missing or not complete, the run goes on, and its summary says that the agent does not know everything that people corrected.

If your issues are in another repository than the workflow, GitHub's built-in token cannot read them. Give this job a token that can, as `MENDWIRE_WRITE_TOKEN`.

`mendwire triage --issue`, which answers the label `triage`, reads the corrections itself. Its job can already read issues, and runs no code of a project.

## What it can never change

- **None of it is a proof.** To say "not affected", the agent still has to show a line of the project's code, or a search that finds nothing in it.
- **What it says about a region is information for people.** It sets no priority, and closes or fixes nothing.
- **None of it gives instructions.** The agent takes them from [its skill](./agent.md#the-instructions) only, and all these texts as evidence.

Mendwire looks up each reason why an attacker can or cannot reach something in a region. It does that when the agent answers, when a saved answer is used again, and once more in the job that writes the issues. What it cannot find becomes `unknown`. Only whole sentences count, but it cannot tell whether a sentence really supports the answer. So read it when it matters.

## Does it help?

The [eval](./eval.md#the-arms) measures that for the texts about the organization and the regions, with the arm `single-knowledge`:

- **The organization's text** can change the answers. Keep it when this arm has no more dangerous answers than `single`, and is right more often or costs less.
- **The texts about regions** only count for who can reach the weak part there, so do not expect them to make this arm right more often. Judge them by the column [Exposure](./eval.md#read-the-report): keep them when the agent is often right there, and never or hardly ever dangerous.

The arm `single-false-region` shows whether a false sentence about a region can fool the agent, and `single-corrections` whether your corrections help it.

## Leave out

- **Secrets.** Mendwire hides only common kinds of keys, and whoever runs your [model](./agent.md) receives these texts.
- **What the readers of your issues and pull requests may not know.** An issue shows the `id` of a deployment, or a sentence from the region's text. The agent can also repeat any of these texts in the reason for its answer, which issues show, and in the pull requests of a private repository.
