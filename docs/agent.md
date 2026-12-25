---
title: "The AI agent"
sidebarTitle: "Models and instructions"
description: "Choose an AI model, set what it may cost, and see what it can read."
icon: "bot"
---

The agent does these jobs:

- It finds out whether a vulnerability affects a project.
- It says whether [a mistake in your own code](./what-it-checks.md#let-an-agent-look-at-them) is real, and can [repair it](./configuration.md#repairs-of-your-own-code).
- It repairs an update that does not work.
- It writes temporary workarounds.

You choose which AI model does them.

## Choose a model

1. **Look at the list.** It shows what LLM Gateway offers now, with prices, and only models that can do this work: they use tools and have room for 128,000 tokens. It needs no key.

```bash
mendwire models glm
```

2. **Test the model.** It gets six triage questions and one broken update, all on small made-up projects with known results. The command fails when the model calls a vulnerable project safe, or cannot do the work. It needs the key from the table below, here `LLM_GATEWAY_API_KEY`.

```bash
mendwire models test llmgateway/glm-5.4
```

3. **Put the name into `mendwire.yml`.** Triage and changes can use different models:

```yaml
triage:
  model: llmgateway/glm-5.4
agent:
  model: claude-sonnet-5-6
```

The name says who runs the model:

| Name | Runs in | Needs |
| --- | --- | --- |
| `claude-sonnet-5-6` | Claude Code | `ANTHROPIC_API_KEY`, or on your computer the login of the `claude` command |
| `llmgateway/glm-5.4` | Mendwire, through [LLM Gateway](https://llmgateway.io) | `LLM_GATEWAY_API_KEY` |
| `NAME/model` | Mendwire, through your own provider | what you write under `providers` |

The test is small, so a model that passes can still be wrong. To compare models on a real project, save the answers of one and correct them by hand. `affected` and `not affected` need a proof:

```bash
mendwire triage path/to/project --format json > answers.json
```

Then see which answers of another model are different, or with `--team` those of [a team of agents](./team.md):

```bash
mendwire triage path/to/project --expect answers.json --model llmgateway/glm-5.4
```

A new `triage.model` answers everything again, within the cost limit. An answer of a model in [`triage.backup`](#a-model-for-each-job) stays.

## Add your own provider

Any service or local server works if it understands OpenAI's chat format and tools:

```yaml
providers:
  - name: openai
    url: https://api.openai.com/v1
    key: OPENAI_API_KEY         # the name of the variable, never the key
    prices:                     # dollars for a million tokens
      - model: gpt-6.3-astra
        input: 8
        output: 40
  - name: local
    url: http://127.0.0.1:8080/v1
    prices:
      - model: my-model         # 0 and 0: it costs nothing
        input: 0
        output: 0
```

- **Prices** make the cost limits work. Without them, Mendwire stops, unless the provider reports the cost. A gateway that uses your own key can report $0: then add the price as well.
- **In the workflows**, add the key next to `LLM_GATEWAY_API_KEY` in `mendwire.yml` and `triage.yml`, in `.github/workflows`.
- **On your computer**, name the file with `--config`. `mendwire triage` refuses providers from a file that it only found in the project, because a stranger's project could send your key to its author.

Whoever runs the model receives the code that the agent reads.

## A model for each job

<Note>

These settings are newer than version 0.3.0. Until the next release, [build Mendwire yourself](./install.md#build-the-newest-version) to use them.

</Note>

One model can do everything. But you can also take a cheap one for the first try, a strong one for what stays open, and a different one for [the second look](./how-it-works.md#a-second-agent-doubts-each-answer):

```yaml
triage:
  model: llmgateway/glm-5.4
  backup: [claude-sonnet-5-6]              # takes over when a provider fails
  backup_when_not_sure: true               # also when an answer stays open
  second_look: true
  second_look_model: openai/gpt-6.3-astra  # doubts the answers
agent:
  model: claude-sonnet-5-6
  backup: [llmgateway/glm-5.4]
```

| Setting | Who does what |
| --- | --- |
| `triage.backup`, `agent.backup` | The next model of the list takes over when the provider of the one before is down, refuses the key or does not know the model. |
| `triage.backup_when_not_sure` | The next model also gets a question when the answer is `not sure`, has no good proof, or never came. This costs more, so it is off until you turn it on. |
| `triage.second_look_model` | Tries to prove the answers wrong. Without it, the model that answers does this too, and can make the same mistake twice. When it cannot be used, the models that answer take its place. |
| `plan.model` | Makes [the plan of a run](./plan.md). Without it, the triage model does, and `triage.backup` takes over for it. A plan model of its own has no backup: when it cannot be used, the run keeps its usual order. |
| `team.helpers_model` | Runs every agent of [a team](./team.md) but the lead. When its provider is down, the lead's model takes its place. |

- **The limits stay the same.** All models share what a question, a repair, a run and [the month](#a-limit-for-each-month) may cost. When a question has used up its money, no other model gets it.
- **Each model gets the whole time limit.** A provider that is down usually says so at once. One that takes a question and never answers can use up the time and the money of that question.
- **A repair only changes hands before it has begun.** After the first answer of a model, half a change can be in the files, so nobody takes over in the middle.
- **[Missing access checks](./what-it-checks.md#missing-access-checks) use the same models.** A mistake there always gets a second look, so `second_look_model` also works for it when `second_look` is off. `backup_when_not_sure` is only about the answers: the list of the places goes to the next model when a provider fails, and not when a file is left over.
- **You see who answered.** Each answer has the name of its model in the JSON, and in the issue about a vulnerability. When several models gave answers, `mendwire triage` and the issue about your own code name them too. It also says which model could not be used and why, and so does the summary of a run.
- **All of them have to be ready.** When a key is missing, `run` and `triage` stop before they ask anything, and say which one. `mendwire access` shows every model with its jobs.
- **Test each of them** with `mendwire models test`. On your own computer, Mendwire remembers what passed, and warns about a model in `mendwire.yml` that never did. In CI there is no warning, because each machine there is new.
- **The code goes to the provider of every model that you name.** So only you can write this list: `mendwire triage DIR` ignores it in a file that it only found in the project.

Nobody has measured yet which mix is worth its price. [The eval](./eval.md#compare-several-models) can compare yours with a single model.

## What the agent sees

- the project's code, but not files such as `.env`, `.npmrc` and `*.pem`. In the workflows, for `mendwire run` and for the [eval](./eval.md) you can turn on [Gitleaks](./configuration.md#other-tools): every other file in which it finds a secret then stays closed too. `mendwire triage DIR` does not look for secrets
- the advisory, and whether attackers use the vulnerability
- for a mistake in your own code, the rule, and up to 12 lines before and after the place. For its repair, also your test commands, and what the tests said
- for [missing access checks](./what-it-checks.md#missing-access-checks), the names of all files with code, and then one place after the other, with the lines around it
- your [notes](./configuration.md#notes-about-a-project), and your text about [the organization](./configuration.md#the-organization-and-the-regions). For repairs, workarounds and reviews, it only gets them in a private repository
- for the repair of an update, what triage found out about its vulnerabilities, with the lines that prove it. Like the notes, only in a private repository, and only when `triage.mode` is `suggest` or `lead`
- for triage, also your reasons in `ignore`, earlier answers about the same package, and what you wrote about the regions of the repository: the texts, and the deployments of this repository
- what a person wrote in the issue, or the output of the test or CI job that failed
- for [a review](./how-it-works.md#when-you-want-something-else), what people who may push have asked for, without their names, and what the pull request changes

The lead that [plans a run](./plan.md) sees no code at all.

## What it may cost

You set the limits in [mendwire.yml](./configuration.md). Mendwire adds up what each request cost:

- The last request can go a little over a limit, because its cost is only known afterwards.
- When the agent runs out of time, or the system stops it, nobody knows what it spent. Then the whole limit counts, unless the model costs nothing.
- When a run is stopped, the file of [`--memory`](./commands.md#run) keeps the answers and the changes that are paid for. The next run tests the changes again, and does not pay twice.
- An update that the agent could not repair rests for 7 days, and so does a question that it could not finish. A model that cannot be used now starts no pause.
- A workaround for a public repository has no pull request that a later run could find, so the agent writes a new one after 30 days. The same goes for a repair of its own code.
- When GitHub refuses a pull request, the work of the agent is not lost yet: solve the problem, and run the job `publish` again within 8 hours. What a newer run has changed since then stays as it is. Look twice at a pull request that opens this late: the problem may be solved by then.

### A limit for each month

<Note>

This limit is newer than version 0.3.0. Until the next release, [build Mendwire yourself](./install.md#build-the-newest-version) to use it.

</Note>

The other limits are for one run or one question. This one is for all that the agent does in a calendar month, in UTC:

```yaml
limits:
  monthly_usd: 50
tracker:
  repository: acme/security # keeps the issue about the costs
```

| When | What happens |
| --- | --- |
| 80% is spent or set aside | the run and the weekly summary say so. The rest is only for urgent vulnerabilities, and for the label `triage` |
| everything is spent or set aside | no question and no repair starts any more, and the run says how many waited. Checks, updates, pull requests and issues go on |
| the next month begins | the whole amount is there again |

It counts `mendwire run`, the label `triage` and [the eval](./eval.md#what-it-costs). It does not count what you start on your own computer: `mendwire triage` without `--issue`, and `mendwire models test`.

Two runs at the same time never spend the same dollar. Before a run, a job of its own sets money aside: all that the run can need, but at most half of what is left, unless that is too little for one question or repair. After the run, `publish` gives back what was not spent. [Setup](./setup.md#a-limit-for-each-month) shows the workflow.

- **Without that job,** no agent works, and the run says why. A limit that nobody can check is no limit.
- **When a run is stopped** before it can say what it cost, all that was set aside for it counts. `mendwire costs` shows such runs, and [`mendwire costs settle`](./commands.md#costs-reserve-settle) corrects the amount.
- **When you run only a failed job again** in GitHub, its agent gets no money, because the first try may have spent it. Run the whole workflow again instead.
- **When nobody knows the price of a model,** the agent stops after the first job with it, because the limit cannot count it. Add the [price](#add-your-own-provider), or 0 if the model is free.

The amounts come from the job that also runs the code of your projects. [Hostile code could change them](./safety.md#what-you-should-do), so set a limit at your provider too.

### See where the money goes

`publish` keeps an issue in the tracker about the costs, also without a limit. `mendwire costs` prints the same text. For this month and the last one, it shows:

- the costs and the tokens by repository, by kind of job and by model, where the helpers of a team belong to the job of their lead, and how much of the input the provider still knew from an earlier request, which is cheaper
- the five most expensive jobs
- what the money brought: what an answer and a repaired update cost on average, and how much went into work that was thrown away

A model without a price is shown as "unknown", and never as free.

## A map of the code

Every turn sends the whole conversation again, so what an agent reads early is sent many times. That is why an agent can read only some lines of a file. And with [Graphify](https://github.com/Graphify-Labs/graphify) installed, it can ask a map which lines those are: which functions a file has, and what calls them.

```bash
uv tool install graphifyy==0.9.133
```

Nothing else needs to be set up. Mendwire draws the map in a temporary folder, only when the agent asks, without a language model and without your keys. It never reads a map that comes with a project. `graph: false` turns it off.

This is how much an agent reads to find out what a function does and what calls it, in tokens. It is the mean of 60 functions each, counted as four characters for a token:

| | Express | Cobra | Flask |
| --- | --- | --- | --- |
| up to 400 lines at once, as before | 5,700 | 8,300 | 9,900 |
| only the lines around each match | 2,700 | 4,000 | 3,900 |
| the map, and then every match that it missed | 2,600 | 3,700 | 3,400 |
| only what the map shows | 1,100 | 2,100 | 1,800 |

**The map misses a lot:** it led to only 29% to 53% of the lines that a search found. So the last row is no goal. The agent hears with every answer that an empty one proves nothing, the map does not count as having looked at the project, and "not affected" still needs a proof that Mendwire can check.

No model took part in this, so it shows what the tools can save, and not what your model saves. For that, compare the arms `single` and `single-graph` of the [eval](./eval.md). To measure your own projects:

```bash
MENDWIRE_MEASURE=../web:../api go test -run TestMeasureTheMap -v ./internal/agent
```

Models that run in Claude Code read files in their own way, and do not use the map. [A team](./team.md#the-graph-of-the-code) has more tools for it.

## Several agents

[A lead agent](./plan.md) can decide what a run does first. This is off by default.

One agent does each job alone, unless you turn on [a team](./team.md): then it can create other agents, within the same limits for money and time.

## The instructions

Every model gets the same instructions, in the [Agent Skills](https://agentskills.io) format:

| File | For |
| --- | --- |
| [triage-vulnerability](https://github.com/yezz123/mendwire/blob/main/skills/triage-vulnerability/SKILL.md) | does it affect the project, and what proves it |
| [second-look](https://github.com/yezz123/mendwire/blob/main/skills/second-look/SKILL.md) | is an answer wrong that another agent gave |
| [plan-run](https://github.com/yezz123/mendwire/blob/main/skills/plan-run/SKILL.md) | what a run does first, and which job gets which money |
| [judge-code](https://github.com/yezz123/mendwire/blob/main/skills/judge-code/SKILL.md) | is a mistake in your own code real, and what proves it |
| [doubt-code](https://github.com/yezz123/mendwire/blob/main/skills/doubt-code/SKILL.md) | is it wrong that a place in your own code is harmless |
| [list-entries](https://github.com/yezz123/mendwire/blob/main/skills/list-entries/SKILL.md) | where data from outside comes in, and who should be allowed to use each place |
| [check-access](https://github.com/yezz123/mendwire/blob/main/skills/check-access/SKILL.md) | can somebody use such a place who should not, and what proves it |
| [doubt-access](https://github.com/yezz123/mendwire/blob/main/skills/doubt-access/SKILL.md) | is it wrong that a check is missing |
| [repair-update](https://github.com/yezz123/mendwire/blob/main/skills/repair-update/SKILL.md) | an update that breaks something |
| [write-workaround](https://github.com/yezz123/mendwire/blob/main/skills/write-workaround/SKILL.md) | no update can be installed yet |
| [answer-review](https://github.com/yezz123/mendwire/blob/main/skills/answer-review/SKILL.md) | people [want something else](./how-it-works.md#when-you-want-something-else) in a pull request |
| [show-mistake](https://github.com/yezz123/mendwire/blob/main/skills/show-mistake/SKILL.md) | a test that fails because of a mistake in your own code |
| [repair-code](https://github.com/yezz123/mendwire/blob/main/skills/repair-code/SKILL.md) | the change that repairs this mistake |

They are part of the program, so a change needs a new build. Name no model, vendor or tool in them, and stay under 1,000 words; a test checks both. Then run `mendwire models test` with a large and a small model.

### Guides

Some questions need more knowledge than these files have room for. So the agent can open a guide, a text of one page, when it needs one:

| Guide | For | Helps with |
| --- | --- | --- |
| [check-injection](https://github.com/yezz123/mendwire/blob/main/skills/guides/check-injection/SKILL.md) | triage, your own code, tests for a mistake | queries, commands, templates, file paths, archives, requests to other servers, stored objects |
| [check-browser-code](https://github.com/yezz123/mendwire/blob/main/skills/guides/check-browser-code/SKILL.md) | triage, your own code, tests for a mistake | script injection, prototype pollution, messages between pages |
| [check-sign-in-and-http](https://github.com/yezz123/mendwire/blob/main/skills/guides/check-sign-in-and-http/SKILL.md) | triage, your own code, missing access checks, tests for a mistake | tokens, sign-in, access rules, headers, caches |
| [check-ai-use](https://github.com/yezz123/mendwire/blob/main/skills/guides/check-ai-use/SKILL.md) | your own code, tests for a mistake | what a model writes, orders in a text, agents and tools with too many rights |
| [check-denial-of-service](https://github.com/yezz123/mendwire/blob/main/skills/guides/check-denial-of-service/SKILL.md) | triage | slow patterns, unpacking, missing limits, crashes |
| [check-native-code](https://github.com/yezz123/mendwire/blob/main/skills/guides/check-native-code/SKILL.md) | triage | memory errors in packages with parts in C, C++ or unsafe Rust |
| [doubt-the-answer](https://github.com/yezz123/mendwire/blob/main/skills/guides/doubt-the-answer/SKILL.md) | triage, your own code, missing access checks | trying to prove an answer wrong before handing it in |
| [find-every-case](https://github.com/yezz123/mendwire/blob/main/skills/guides/find-every-case/SKILL.md) | repairs, workarounds, reviews | finding all places with the same cause |
| [check-the-change](https://github.com/yezz123/mendwire/blob/main/skills/guides/check-the-change/SKILL.md) | workarounds, reviews, repairs of your own code | looking for gaps in a finished change |

- **They work with every model**, for one agent, for [a team](./team.md) and in Claude Code.
- **They cost little until one is opened.** The agent only sees a list of names, which adds about 270 tokens to each request of a triage, 240 to one about your own code, and 120 to 140 to one of a change. A guide has 370 to 620 tokens. These numbers count four characters for a token.
- **They are texts, not programs.** They hold no script and give the agent no new rights. A guide does not count as having looked at the project, and proves nothing.
- **A project cannot bring its own.** The guides are part of Mendwire. `mendwire triage DIR` also ignores the option `guides` in a file that it only found in the project.
- `guides: false` turns them off. The arm `single-guides` of the [eval](./eval.md) measures what they add. Nobody has measured that yet.

We wrote `check-ai-use` ourselves. The others are based on the skills of [Cloudflare](https://github.com/cloudflare/security-audit-skill) and [Trail of Bits](https://github.com/trailofbits/skills), at one exact version each, and were shortened and written again for this job. They [keep the license of their source](https://github.com/yezz123/mendwire/blob/main/skills/guides/NOTICE.md): MIT for those of Cloudflare, and CC BY-SA 4.0 for those of Trail of Bits.

To add one, write a `SKILL.md` in a new folder of `skills/guides`, name it in `skills/skills.go` and in the notice, and stay under 500 words. Read the source yourself first, because its text steers the agent.

### What the files cannot change

The rules that must hold are in the code, not in these files: Mendwire checks each proof, sets the priority, limits the cost and [protects files](./safety.md#files-that-it-never-changes). When the agent's work on an update breaks a rule or does not help, it is thrown away, and the summary of the run says why.
