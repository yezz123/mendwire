---
title: "A plan for the whole run"
sidebarTitle: "The plan of a run"
description: "Let a lead agent decide what a run does first, and which work gets the money."
icon: "list-ordered"
---

<Note>

The plan is newer than version 0.3.0. Until the next release, [build Mendwire yourself](./install.md#build-the-newest-version) to use it.

</Note>

A run has one limit for the money of its questions, [`triage.max_budget_usd`](./configuration.md#triage). Without a plan, it works on a few repositories at a time, in the order of `mendwire.yml`. When the money is used up, the rest waits for the next run. So a tool that only your staff can reach may use up what a public shop needed.

With a plan, Mendwire checks all repositories first. Then an agent, called the lead, sees everything that is left to do and decides what comes first.

## Turn it on

It is off by default, because it costs money. Nobody has tried it with a real model yet.

```yaml
triage:
  mode: watch            # or suggest, lead; without triage there is no plan
plan:
  enabled: true
  model: llmgateway/glm-5.4 # default: the model of the triage
```

[Any model](./agent.md#choose-a-model) that can do the other work can plan too. `mendwire access` shows whether its key is there.

Write down what the lead cannot see in the code, in [the notes about a project](./configuration.md#notes-about-a-project) and [the regions](./configuration.md#the-organization-and-the-regions): who can reach it, and what it is for. This helps it more than anything else.

## What happens

1. **Mendwire checks every repository**, without a model.
2. **What attackers already use comes first.** Mendwire asks about these vulnerabilities, updates them and writes workarounds before the lead sees anything. No plan can move or stop this.
3. **The lead gets a list of jobs** with numbers, and what each of them can cost:

| Job | What it is |
| --- | --- |
| vulnerabilities, high or critical | questions about one repository, also about vulnerabilities without a rating |
| vulnerabilities, the rest | the other questions about it |
| own code | questions about [mistakes in its own code](./what-it-checks.md#let-an-agent-look-at-them), in the same two parts |
| updates | the updates of the repository, their repair by the agent, and its answers to [reviews](./how-it-works.md#when-you-want-something-else) |
| workarounds | temporary changes, where no update helps |
| missing access checks | the search for [missing access checks](./what-it-checks.md#missing-access-checks), if you turned it on. It has [money of its own](./configuration.md#access-checks) |
| repairs of own code | [tests and changes](./configuration.md#repairs-of-your-own-code) for mistakes that are real, if you turned them on |

4. **The lead chooses** the order, a share of the money for each job, and what waits for the next run. It gives a reason for each choice.
5. **Mendwire does the work** in this order, [`limits.parallel`](./configuration.md) jobs at a time, and one at a time in each repository.
6. **The lead can look again.** It can name jobs whose result may change the plan, and then gets the list once more. It plans at most ten times in a run.

You can [tell the lead something](./steer.md#tell-the-lead-something) while the run works. It then plans again, also when it wanted to look no more.

The [summary](#read-the-summary) shows the plan and what came of it.

## What the lead cannot do

- **It only chooses from the list.** Mendwire refuses a plan with a job that is not there, and tells the lead what is wrong with it.
- **It cannot skip an update.** Updates cost no money of a model. When the lead leaves them out, they come last, and only the repair by the agent waits.
- **It cannot spend more.** The plan pays from `triage.max_budget_usd`, and has a limit of its own. Repairs keep [the limits](./configuration.md) `agent_runs` and `agent.max_budget_usd`. With [a limit for each month](./agent.md#a-limit-for-each-month), the plan pays from that as well, and never from the part that is kept for urgent vulnerabilities.
- **It cannot mix up the order in a repository.** Questions come before updates, because the answers say what is urgent. Workarounds and repairs of your own code come last.
- **It sees no code, no file and no token.** It gets the names of the repositories and packages, the ratings, the chance of attacks, the answers so far, and what you wrote down about the projects and the organization. From the regions, it only hears whether everybody can reach a part of the project. Its reasons are in the summary.
- **It cannot lose a job.** One that it does not name runs at the end.

A name or a note could try to talk the lead into something. The worst that can come of it is a bad order, or questions that wait for the next run. Nothing that attackers use can wait because of it.

## When there is no plan

The run works in its usual order when:

- the model cannot be used, or hands in no plan that Mendwire can accept. The summary says why
- there is enough money for every question, and at most one repository waits for a search for missing access checks. A plan would only cost some of it
- only one job is left

With more than 150 jobs, the lead chooses from the most urgent ones. The others keep the usual order.

## When a run is stopped

[The file of `--memory`](./commands.md#run) keeps the plan for 24 hours, with the answers and the changes by the agent that nobody has published yet. The next run goes on with that plan, if it knows all the jobs that are left, and pays for nothing twice. It tests each saved change again before it counts.

All repositories stay on the disk until their last job is done. That can take more room than a run without a plan.

## Read the summary

| Column | What it says |
| --- | --- |
| Placed by | who decided about the job: a rule, the lead, or nobody, so that it had its usual place |
| State | `done`, `left out` by the lead, `stopped` because the run ended first, or `failed` |
| Cost | what it cost, and what it could use |
| Result | for example how many vulnerabilities affect the project |
| Why | the reason of the lead |

## Is it worth it?

Nobody has measured that yet. [The eval](./eval.md#compare-the-plan-with-the-usual-order) can: it shows how many real problems each order finds for the same money.

## The options

| Option | Default | What it does |
| --- | --- | --- |
| `plan.enabled` | `false` | turns the lead on |
| `plan.model` | the triage model, and [its backup](./agent.md#a-model-for-each-job) when a provider fails | who plans |
| `plan.max_budget_usd` | 0.5 | what all plans of a run may cost together. It is a part of `triage.max_budget_usd` |
| `plan.timeout` | `5m` | how long one plan may take |
