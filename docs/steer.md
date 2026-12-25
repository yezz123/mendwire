---
title: "Steer the agents while they work"
sidebarTitle: "Steer the agents"
description: "Say yes before an expensive job begins, stop one agent, and tell the lead what matters."
icon: "hand"
---

<Note>

This is newer than version 0.3.0. Until the next release, [build Mendwire yourself](./install.md#build-the-newest-version) to use it.

</Note>

| You want to | How |
| --- | --- |
| decide yourself whether a job may begin | [`ask_first`](#say-yes-before-a-job-begins) in `mendwire.yml` |
| stop one agent, and let the others go on | [`s`](#stop-one-agent) in [the terminal](./terminal.md) |
| tell the lead what matters today | [`t`](#tell-the-lead-something) in the terminal |

All of this works with every model. A yes and a stop cost nothing, but the lead plans again for a sentence, and that costs a little. Nobody has tried it with a real model yet.

## Say yes before a job begins

Write down which jobs wait for you:

```yaml
ask_first:
  jobs: [repair, workaround]
  above_usd: 1           # and everything else that may cost more than this
  wait: 10m
```

| Job | What the agent wants to do |
| --- | --- |
| `question` | find out which vulnerabilities of a package affect a project |
| `code` | judge [the mistakes in one file](./what-it-checks.md#let-an-agent-look-at-them) of your own code |
| `access` | look for [missing access checks](./what-it-checks.md#missing-access-checks) in a repository. One yes covers the whole search |
| `repair` | repair an update that breaks the tests |
| `workaround` | write a temporary change, when no update helps |
| `repair-code` | write a test and [a repair](./configuration.md#repairs-of-your-own-code) for a mistake in one file of your own code |
| `review` | do what people [ask for in an open pull request](./how-it-works.md#when-you-want-something-else) |
| `plan` | [plan the run](./plan.md) |

One yes covers all attempts of a job, and [the second agent](./how-it-works.md#a-second-agent-doubts-each-answer) that doubts its answers. What an agent did in an earlier run is paid for, so it needs no yes. A job that waits does not hold up the others.

This is only for `mendwire run`. When you start `mendwire triage` or set the label `triage` on an issue, you have said yes already.

### In the terminal

Start the run in [`mendwire tui`](./terminal.md). When a job waits, the top line says `1 for your yes`.

1. Press `7` for the page Agents. The jobs that wait are at the top, with what they want to do and what they may cost.
2. Choose one and press `a`.
3. Press `y` for yes, `n` for no, or `esc` to decide later.

Without an answer, the run leaves the job out after `wait`. From then on it does not wait for each of the other jobs again, until you press a key. So a run goes on when you are away.

### In a workflow

Nobody can answer there, so the run leaves these jobs out at once. Updates that need no repair still come. The summary has a list of what was left out, and the name to allow each job:

```text
### Jobs that did not run to their end

| Job | About | At most | What happened |
| --- | --- | ---: | --- |
| repair | acme/shop: next | $4.00 | It needs a yes, and nobody was there to ask. |

To allow a job, start the run with its name: `--approve repair:acme/shop:next`.
```

To say yes on GitHub, give your workflow a field for these names:

```yaml
on:
  workflow_dispatch:
    inputs:
      approve:
        description: Jobs to allow, such as repair:acme/shop:next
        required: false
```

Then pass it on to the run, as a variable. GitHub would put it into the script as it is otherwise, and a text could then become a command:

```yaml
      - name: Check the repositories and prepare updates
        env:
          APPROVE: ${{ inputs.approve }}
        run: >-
          exec mendwire run --output "$RUNNER_TEMP/results"
          --memory "$RUNNER_TEMP/memory.json" --summary "$GITHUB_STEP_SUMMARY"
          ${APPROVE:+--approve "$APPROVE"}
```

Now open **Actions**, choose the workflow, press **Run workflow** and fill in the field. A comma separates several names. With `--memory`, the new run does not pay again for what the last one found out.

Everybody who can write to the repository of the workflow can do this. If only some people may say yes, put the job into [an environment with required reviewers](https://docs.github.com/en/actions/how-tos/deploy/configure-and-manage-deployments/manage-environments). Then the whole run waits for one of them. In a private repository, this needs GitHub Enterprise.

### The names for --approve

| Name | Allows |
| --- | --- |
| `all` | every job |
| `repair` | every job of this kind |
| `repair:acme/shop` | every repair in this repository |
| `repair:acme/shop:next` | the repair of this package |
| `code:acme/shop:src/cart.py` | questions about this file |
| `workaround:acme/shop:next/GHSA-xxxx-xxxx-xxxx` | the workaround for this vulnerability |

The names count for one run. Nothing remembers them.

## Stop one agent

On the page Agents, choose the agent, and press `s` and then `y`.

- **The other agents go on,** and can use the money that is left.
- **It ends after its current request,** so that Mendwire knows what it cost. After two minutes, that request is cut off as well. An agent in Claude Code ends at once, and then its whole limit counts as spent, because nobody knows better.
- **Nobody goes on with its job.** A second agent does not look at its answers any more, and they say so.
- **What it has found out so far stays:** answers that passed the checks, and changes that passed the tests. A change that is not finished is thrown away, and the update without it stays.
- **It rests for a week,** like a job that failed, if you use [`--memory`](./commands.md#run). So the next run does not begin with it again.

[Another model](./agent.md#a-model-for-each-job) does not take over from an agent that you stopped.

`x` still stops the whole command.

## Tell the lead something

With [a plan](./plan.md), an agent called the lead decides what the run does first. Press `t` on the page Agents, write a sentence, and press `enter`:

```text
The API goes offline tomorrow. Look at the shop first.
```

The lead plans again as soon as a job ends, and your sentence is marked as the word of the person who watches. It can change the order, the money for each job, and what is left out. It cannot do more than [what a plan can](./plan.md#what-the-lead-cannot-do). The summary shows what you wrote, so do not write a password there.

A run takes up to ten sentences, with 500 characters each. Each new plan is paid from [the money for plans](./plan.md#the-options), so the limit of the run still holds. When the lead has planned for the last time, `t` says so.

## Who can steer

Only the person at the terminal that started the run. The keys work inside that one program. It opens no port and reads no file for this, so these cannot steer anything:

- a page in a browser, also [the dashboard](./dashboard.md), which only shows things
- the code of a project that is checked
- the text of a vulnerability, a note or a file, whatever it says

## The options

| Option | Default | What it does |
| --- | --- | --- |
| `ask_first.jobs` | none | the kinds of jobs that wait for a yes |
| `ask_first.above_usd` | 0 | every job that may cost more than this waits too. 0 turns it off |
| `ask_first.wait` | `10m` | how long a job waits in the terminal |
