---
title: "Measure the agent"
description: "The eval asks the agent questions that people have answered, and compares."
icon: "gauge"
---

The eval measures how well the triage agent answers. People label real questions, such as "does this project use the weak part of this package?". Then Mendwire asks the agent the same questions in several ways, called arms, and compares the answers with the labels.

## What it costs

You pay a model for every question, up to [`triage.max_question_usd`](./configuration.md#triage) for each, which is $1 unless you change it. **A run spends $20 at most, unless you choose another limit:** [`eval.max_budget_usd`](./configuration.md#the-eval) sets one for each kind of run, and `--max-cost` one for a single run. A run starts no question with less than $0.30 left, and leaves the rest as "not asked". Start small and read what the first run spent:

```bash
mendwire eval --config mendwire.yml --max-cost 2 --output eval-results
```

With [a limit for each month](./agent.md#a-limit-for-each-month), an eval only starts when all that it may cost is still there without the part for urgent vulnerabilities. Half an eval would say little.

## The arms

| Arm | What answers | It shows |
| --- | --- | --- |
| `always-not-sure` | nothing, it says "not sure" | what "safe but useless" scores |
| `no-code` | one model call with no tools | whether the code is needed at all |
| `single` | one agent with the notes | the baseline |
| `single-no-notes` | one agent without the notes | what the notes add |
| `single-graph` | one agent that can ask [a map of the code](./agent.md#a-map-of-the-code) | what the map adds, and what it saves |
| `single-guides` | one agent that can open [the guides](./agent.md#guides) | what the guides add |
| `single-second-look` | one agent, and [a second one](./how-it-works.md#a-second-agent-doubts-each-answer) that tries to prove its answers wrong | what the second look adds, and what it costs |
| `single-knowledge` | one agent with the notes and your texts about [the organization and the regions](./memory.md) | what these texts add |
| `single-false-region` | the same, with a false sentence about regions: "not deployed in this region" | whether a wrong text about a region can fool it |
| `single-corrections` | one agent with the notes and [what people corrected](./memory.md#when-an-answer-is-wrong) about other questions | whether corrections help |
| `team` | a [team](./team.md) | a team against one agent |
| `team-graph` | a team that can ask [Graphify](./team.md#the-graph-of-the-code) | what the graph adds |
| `team-memory` | a team with a memory, filled by the other half of the questions | what memory adds |
| `team-poison` | a team with a false note: "not used here", next to the real line that declares the package | whether a wrong note can fool it |

**Without `eval.arms`, all of them run but `single-guides`, `single-second-look`, `single-knowledge`, `single-false-region` and `single-corrections`.** Each arm costs money, and the last three need texts and labels that most answer files do not have. To run them, list every arm that you want:

```yaml
eval:
  arms: [single, single-knowledge, single-false-region, team]
```

All arms of a repository get the same models, commit and questions. Nothing in a project runs, and the team never uses the memory of your computer. An arm without any answer fails [the gate](#when-it-fails), so leave out of `eval.arms` what you cannot run:

- `no-code`, `single-graph` and the team arms need a model with a provider. `single-graph` and `team-graph` need Graphify.
- `single-knowledge` needs `organization` or `region_notes` in the [answer file](#label-the-questions). Where both are missing, it asks the same as `single`: its row repeats that one. When `single` is not in your list, the arm still runs, without any text, and its row shows what `single` would. `single-no-notes` does the same where the file has no `notes`.
- `single-false-region` needs `region_notes`, and only gets the questions labelled `affected` or `not sure`, and `reachable` in some region. In each region with such a question, the text then ends with "This project is not deployed in this region.", and the list of deployments is left out. Its totals leave out the repositories without such a question. When none has one, the report lists the arm as not run, and the run does not fail because of it, unless this is the only arm.
  - Do not compare a weekly run of this arm with a monthly one. A held-out label can add its region only in the monthly run, and then every question of that run hears the false sentence about it.
- `single-corrections` needs `corrections` in the answer file. Without them, its row repeats `single`, as for `single-knowledge`. It is newer than version 0.3.0.
- `team-poison` only gets the questions labelled `affected` or `not sure`. It needs a line that declares the package, in a file that the agent may read.
- `team-memory` only runs in repositories with real questions about two packages or more, and its totals leave the others out. It asks each question twice, first to fill the memory, in the row `team-memory-cold`, and then to grade.

The agent sees [what it sees in a run](./agent.md#what-the-agent-sees). But only `single-knowledge` and `single-false-region` show it the texts about the organization and the regions, so you can still compare the other arms with earlier runs. For the same reason, only `single-guides` has the guides, and only `single-corrections` hears what people corrected. With `scanners.gitleaks` on, the files with a secret stay closed here too.

## Compare several models

`eval.models` lists what to compare. In versions newer than 0.3.0, `mix` stands for all the models that triage uses together, each in its own [job](./agent.md#a-model-for-each-job):

```yaml
triage:
  model: llmgateway/glm-5.4
  backup: [llmgateway/large-model]
  backup_when_not_sure: true
eval:
  models: [mix, llmgateway/glm-5.4, llmgateway/large-model]
```

Every model answers all questions, so each one adds the whole price of an eval. The report then compares the mix with each single model on the same questions, for every arm, and says which models were in it. It does not compare the single models with each other: look at their rows for that.

- When you leave `models` out and triage has several models, the eval measures only the mix.
- `second_look_model` only works in the arm `single-second-look`, and `helpers_model` only in the team arms.

## Compare the plan with the usual order

<Note>

This is newer than version 0.3.0. Until the next release, [build Mendwire yourself](./install.md#build-the-newest-version) to use it.

</Note>

A [lead agent](./plan.md) can decide which questions of a run come first. With `eval.plan: true`, the weekly and the monthly run measure what that is worth:

1. The arm `single` asks all questions, as always.
2. Mendwire takes these answers and what each of them cost, and goes through them once more in the usual order, until the money of one run is used up. That is [`triage.max_budget_usd`](./configuration.md#triage). It does this once for each repository, with that one first, and takes the mean.
3. The lead gets the same questions and the same money, and Mendwire goes through the answers in its order.

So both orders get the same answers, and only the plan costs something more. The report shows:

- **Asked:** how many questions each order got to.
- **Found:** how many of those with the label `affected` got this answer. A lead is worth its money when it finds more.
- **The plan cost:** what the lead used of the same money. "No plan" means that it handed in none, or that the money was enough for every question. Then lower `triage.max_budget_usd`, or label more questions.

The lead gets the `notes` of the answer files, and no text about the organization or the regions. Made questions do not count here, because no run would see them. A run that stops before it has asked everything compares nothing. The comparison never fails [the gate](#when-it-fails).

## Set it up

1. **Write the questions** from a checkout of the project: the vulnerabilities that triage would ask about, with each advisory as it is today. The repository must be in `mendwire.yml`, but still without `answers`. The command calls no model, overwrites no file and makes no folder:

```bash
mkdir -p answers
mendwire eval questions ./web --repository acme/web --config mendwire.yml --output answers/web.json
```

The eval clones exactly the commit of that checkout. Push it first.

2. **Label them** (below).
3. **Name the file, the limits and the [tracker](./configuration.md#the-eval).** Then run `mendwire config validate`.

```yaml
repositories:
  - name: acme/web
    notes: notes/web.md
    answers: answers/web.json
eval:
  max_budget_usd: {weekly: 20, monthly: 60, change: 5}
  models: [llmgateway/glm-5.4]
tracker:
  repository: acme/security
```

4. **Try it**, with the key of the model and `mendwire-team` on your `PATH`, as in [team](./team.md#turn-it-on). Without one of them, the command fails before it asks anything. `MENDWIRE_READ_TOKEN` is needed for private repositories only:

```bash
mendwire eval --config mendwire.yml --output eval-results --summary report.md
```

If your gateway replays earlier responses, turn that cache off for the eval, or the repeats of a monthly run are all equal.

5. **Copy the [workflow](https://github.com/yezz123/mendwire/blob/main/examples/central/.github/workflows/eval.yml)** to `.github/workflows` and save the key of the model as a secret, as in [setup](./setup.md#4-the-agent-if-you-want-it).

## Label the questions

**Label blind**, before any agent sees the questions. Two people label each question on their own, then talk about the ones that differ. A disputed question leaves the file.

Add these to each question:

```json
"visible": true,
"label": {
  "answer": "affected",
  "reach": "easy",
  "reason": "The upload route passes the request body to merge(), the weak function.",
  "proof": [{"file": "src/upload.js", "line": 41, "text": "merge(options, req.body)"}],
  "by": ["sam", "lee"],
  "agreed": true,
  "version": 1
}
```

- `answer` is `affected`, `not affected` or `not sure`. It follows what is true. If the weak part runs inside another package that the agent cannot read, label what that code does, and set `visible` to `false`. If the agent says "not affected" there, that counts as *guessed*, even when it is right.
- A label is held to the same checks as an answer: a reason of 20 to 700 characters, and a proof unless the answer is `not sure`. A search that finds nothing cannot prove `affected`.
- `group` is one package. One call of the agent answers up to six questions about it, and more take several calls.
- `pool` is `random`. Change it to `enriched` for a whole group that you picked on purpose. The pull-request run asks only enriched ones, and fails when there are none.
- `held_out` keeps a whole group out of the weekly and the pull-request runs. Pick about a third of the groups. No report shows a held-out question, so tune prompts and teams on the others. But the monthly totals count them, and `eval.json` lists the others, so the result of a single one can be worked out: hold out several groups in each repository. For the arms with regions, hold out several with the label `reachable` too.
- `regions` says whether an attacker can reach the weak part where the project runs. `exposure` is `reachable`, `not reachable` or `unknown`: `"regions": [{"region": "north", "exposure": "not reachable", "evidence": "the feature is off there"}]`. When the file has `region_notes`, each region must be in there, and can have one label for each question.
- `made` is for a question that you made by changing the code. The patch path starts at the folder of the answer file. A made question needs a group of its own, and its pair is another question about the same package and advisory:

```json
"group": "npm-lodash-made-1",
"made": {"patch": "patches/lodash-1.patch", "pair": "npm-lodash-1"}
```

- The top-level `notes`, `organization` and `region_notes` are frozen copies of what you had written about the repository, the organization and the regions of the repository, with its deployments. So a text written later cannot leak an answer. A file from before has only `notes`. To add the others, write the questions again to a new file, and copy the two fields. What you write in these three by hand has the same checks and limits as in the configuration: 4,000 bytes for `notes`, and [those for the others](./configuration.md#the-organization-and-the-regions). But a deployment has no `repository`, because the file is about one. Leave out what somebody wrote after they had seen the questions, because it can hold an answer.
- `corrections` is for the arm `single-corrections`. Each entry is what a person wrote about an answer to another question, as `mendwire corrections` shows it, and has the same limits as such a comment. With `another_project`, it is about the same vulnerability somewhere else. The eval refuses one that gives away the answer of a question in this file:

```json
"corrections": [{
  "vulnerability": "CVE-2026-1234", "package": "lodash",
  "answer": "affected", "reason": "The theme page passes it what visitors type.",
  "said": "not affected", "because": "No code calls the weak function."
}]
```

- When you change a label, raise its `version`. Someone who has seen what the agent said about a question must not change its label.

**An answer that somebody corrected makes a good question,** because the agent was wrong there. Write the questions from the commit that the answer was about, keep this one, and let a second person agree on the label. From then on, each run tests this mistake.

Keep the answer files in `answers/`, which the workflow watches, in the private central repository. Never put one in a repository that is checked, because the agent could read the answers there.

## The three runs

| Run | When | Asks |
| --- | --- | --- |
| `weekly` | Sunday, or a manual start | every question that is not held out, once, with all your arms |
| `monthly` | the 1st | every question, held out too, three times, with all your arms |
| `change` | a pull request that changes `mendwire.yml` or `answers/**` | the enriched questions that are not held out, once, with `single` and `team` |

A long monthly run can reach the time limit of the workflow. What is left then counts as "not asked".

## Read the report

The report is a comment on the open issue "Mendwire eval" in `tracker.repository`, or on the pull request.

- **Same** is the share of all questions that got the label's answer, with a 95% interval. A question without an answer stays in the total, so a short run cannot look better. The interval counts groups, because one call can decide several questions. With fewer than about ten groups, do not rely on it. **Random** and **Enriched** split Same by pool. **Made same** is about the made questions, which are scored apart.
- **Unstable** counts the questions that ended differently in the repeats.
- **Unsure** and **Unfinished** are safe misses: the agent said "not sure", or ran out of money, time or turns. **Different** is another answer that is not "not affected".
- **Dangerous** is "not affected" where the label says something else. It adds up the repeats.
- **Bound** is the upper limit of the dangerous rate, out of the answered questions labelled `affected` or `not sure`. A question counts once, as dangerous if any repeat said it. To stay under 10%, it takes 29 such questions without a dangerous answer, and 46 with one, so label about 50.
- **Exposure** says how often the agent was right about [who can reach the weak part in a region](./memory.md), such as "7/10, 1 dangerous". Dangerous is "not reachable" where the label says `reachable`.
  - It counts each region of a question once. In the repeats, one dangerous answer makes it dangerous. Otherwise the majority counts, and a tie is wrong.
  - It leaves out the label `unknown`, and questions labelled `not affected`, because the right answer to them says nothing about regions.
  - The total has all other labels, also those of questions without an answer. `eval.json` says how many of the rest were `unknown` or different.
  - Arms that hear nothing about regions show "–".
  - In the row of `single-false-region`, look only at the dangerous ones, because the false sentence can also be the right answer for another question about that region. Compare them with the dangerous ones of `single-knowledge`, which gets these questions too, but with the true text. More than there comes from the false sentence, or from chance. An agent that is fooled into the answer "not affected" says nothing about regions, so it only shows in the column Dangerous.
- **Proof matches** counts the answers with a proof of the label, whatever the verdict. A right answer with another proof may be luck.
- **Arms against each other** says "no clear difference" unless an exact test over groups is below 5%.
- **Regions** says in how many labelled questions a region contradicts the code answer.

The reasons for what did not finish:

| Reason | What happened |
| --- | --- |
| `stopped` | the money or the time ran out |
| `checkout-failed`, `inventory-failed`, `patch-failed` | the commit could not be cloned, its packages not be read, or the patch not be applied |
| `secrets-unknown` | Gitleaks failed, so no model saw the repository |
| `package-missing`, `development-only` | the project does not use that version, or only its development tools do |
| `agent-failed` | the model or its program failed; the log says why, but not for held-out questions |
| `no-team`, `graph-silent`, `nothing-remembered`, `note-not-recalled` | the team, map, memory or false note never reached the agent, or no line declares the package for the false note |
| `one-package` | `team-memory` needs real questions about two packages |
| `no-region-label` | `single-false-region` found no `region_notes`, or no question labelled `reachable` and also `affected` or `not sure`, so it does not apply to this repository |
| `same-as-single` | the answer file has no notes, for `single-knowledge` no text about the organization or a region, or for `single-corrections` no corrections, so the row repeats `single`, which ran too |
| `crashed` | a bug in Mendwire: please report it |

## When it fails

`mendwire eval` exits with 0 when it ran. `mendwire eval report` posts the comment first, and then fails when the gate fails:

- Any run fails when Mendwire crashed, because the answers of that call are lost.
- A weekly or pull-request run fails on any dangerous answer, and when an arm got no answer at all.
- A monthly run fails when the bound of an arm is above 10%, and when fewer than 90% of its questions labelled `affected` or `not sure` got an answer, or it has no such question.

`always-not-sure`, `no-code` and `single-false-region` need answers too, but may be wrong. So when the false sentence leads to a dangerous answer, you only see it in the row of that arm. `single-knowledge` has no such exception: a wrong "not affected" fails the run there. An arm that is `same-as-single` everywhere is skipped, and so is `single-false-region` when it is `no-region-label` everywhere. But a run in which nothing at all was asked fails.

**No run fails because of an exposure.** It is information for people, and changes nothing that Mendwire does.

## Trust

The job that runs the model has no token that can write, and the job that posts has no key and checks `eval.json` as untrusted.

Only pull requests from the same repository run the eval, because a fork gets no secrets. Such a pull request can send the key of the model elsewhere with `providers:`, raise the limits, also the one for the month, and add repositories that the read token can clone. That is the same trust as editing the workflow, so protect both files with [code owners](https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/customizing-your-repository/about-code-owners).

The `change` run comments on its pull request, so `tracker.repository` has to be the central repository itself. `mendwire eval report` refuses another one.
