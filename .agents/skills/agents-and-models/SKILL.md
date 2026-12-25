---
name: agents-and-models
description: How the agents of Mendwire work, and how to change them so that they work with every model. Use when you change triage, repairs, workarounds, the team, model providers, costs, or the instructions in the folder skills.
---

# Agents and models

## Three ways to run a model

| Way | For | Code |
| --- | --- | --- |
| Mendwire's own loop | LLM Gateway, any provider from `mendwire.yml`, and local servers | `internal/agent/loop.go`, `internal/llm` |
| a team | the same providers, when `team.enabled` is set | `internal/agent/team.go`, `team` |
| Claude Code | models that are named without a provider | `internal/agent/claude.go` |

**A feature has to work in the first way.** Most people use that one, with all kinds of models. When something cannot work in one of the ways, stop with an error that says so, and write it in the docs. Never fall back without a word.

- `internal/llm` speaks the chat format of OpenAI, with tools. Use only what nearly every server understands. If you need more, it must also work without it.
- Do not check for the name of a model or a vendor. When it matters what a model can do, ask the provider or try it.
- A job can have several models. `internal/agent/agent.go` hands it to the next one when a provider fails, and `internal/triage` when an answer stays open. Every answer keeps the name of its model, and all of them share the money of the job.
- Prices come from the provider or from `prices` in the configuration. No price is an error and not zero.

## The rules are in the code

An instruction asks, and only code can make sure. So each of these has a check in Go:

| Rule | Where |
| --- | --- |
| a proof has to be a real line of the project | `internal/triage` |
| with `triage.second_look`, a second agent tries to prove each new answer wrong, and each new `harmless` about a project's own code | `internal/triage/second.go`, `second_code.go` |
| the priority follows fixed rules | `internal/triage/priority.go` |
| files that may hold secrets stay closed | `internal/agent/private.go` |
| the cost, the turns and the time have limits | `internal/agent/loop.go`, `internal/triage/budget.go` |
| a month has a limit, which every job takes its money from | `internal/spend/purse.go` |
| some files may not change | `internal/bundle/protect.go` |

Add a check first, and then the sentence in the instructions that helps a model to pass it. The agent has no shell, no network and no token. Do not give it one.

## Change the instructions

The folder `skills` holds what every model gets for each job. `skills/skills_test.go` checks that the files:

- name no model, vendor or tool
- stay under 1,000 words, because small models lose track
- keep the sentence that instructions come only from this document

Say what to do and how to know that it is done. Take a sentence out for each one that you add. Then try the new text with a large and a small model. Both cost money, so ask first:

```bash
bin/mendwire models test llmgateway/glm-5.4
```

### Guides

`skills/guides` holds short texts that the agent opens only when it needs one, so knowledge about one kind of vulnerability belongs there and not in those files.

- Stay under 500 words, and begin the description with "Use when". The model sees all descriptions in every request.
- Name the guide in `skills/skills.go`, for the jobs that need it.
- Most guides come from others. Read the source yourself, name its exact commit and its license in the guide and in `skills/guides/NOTICE.md`, and bring no script along. The ones under CC BY-SA 4.0 keep that license, so never copy their text into other files.

[The eval](../../../docs/eval.md) measures a change on real questions. Say in the pull request which models you tried, or that nobody has tried one yet.

## Change the team

`team` is a program of its own. It never gets a key: it asks Mendwire for each answer of a model and for each use of a file, so Mendwire keeps the limits. [Its page](../../../team/README.md) describes the messages.

1. Change the messages on both sides: `team/src/protocol.ts` and `internal/agent/team.go`.
2. Raise the version on both sides when an old program would misunderstand a new one.
3. Update the page.
4. Run `make test-team`. Use `make test-memory` too when the database is involved.
