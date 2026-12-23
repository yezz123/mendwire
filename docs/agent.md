# Models and instructions

The agent does three jobs: it finds out whether a vulnerability affects a project, it repairs an update that does not work, and it writes temporary workarounds. You choose which AI model does them.

## Choose a model

1. **Look at the list.** It shows what LLM Gateway offers now, with prices, and only models that can do this work. It needs no key.

```bash
mendwire models glm
```

2. **Test the model.** It gets six triage questions and one broken update, all on small made-up projects with known results. The command fails when the model calls a vulnerable project safe, or cannot do the work.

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

The test is small. Passing it means that a model can do the work, not that it is always right. To compare models on a real project, write down the right answers first, and then run each model:

```bash
mendwire triage path/to/project --expect answers.json --model llmgateway/glm-5.4
```

When you change `triage.model`, the new model answers everything again, within the cost limit. Issues and pull requests name the model.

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

- **Prices** are needed because the cost limits must work. LLM Gateway reports the cost of each request, so it needs none. If nobody says what a model costs, Mendwire stops.
- **In the workflows**, add the key to `env` next to `LLM_GATEWAY_API_KEY`. That is one line in [mendwire.yml](../.github/workflows/mendwire.yml) and one in [triage.yml](../.github/workflows/triage.yml).
- **Your own gateway:** a provider with the name `llmgateway` replaces the built-in one.
- **On your computer**, `mendwire triage` refuses providers from a file that it only found in the project. Otherwise a stranger's project could send your key to its author. If you trust the file, name it with `--config`.

Whoever runs the model receives the code that the agent reads. Check what they do with it before you use them for private projects.

## What the agent sees

- the project's code, but not the files in which Gitleaks found a secret, if [that is on](configuration.md#other-tools)
- the advisory, and whether attackers use the vulnerability
- your [notes about the project](configuration.md#notes-about-a-project), and why you accepted other risks of the same package
- its earlier answers about the same package
- what a person wrote in the issue, or the output of the test or CI job that failed

The weekly summary shows what all of this cost in the last 30 days.

## The instructions

What the agent should do is written in three files, in the open [Agent Skills](https://agentskills.io) format:

| File | For |
| --- | --- |
| [triage-vulnerability](../skills/triage-vulnerability/SKILL.md) | does it affect the project, and what proves it |
| [repair-update](../skills/repair-update/SKILL.md) | an update that breaks something |
| [write-workaround](../skills/write-workaround/SKILL.md) | no update can be installed yet |

Every model gets the same text. They become part of the program, so a change needs a new build. When you change one:

- **Name no model, vendor or tool.** Mendwire adds the names of the tools itself. A test checks this.
- **Say what to do**, in steps, and when each step is done.
- **Keep it short.** Small models lose track of long texts, so a test allows at most 1,000 words.
- **Test it with two models**, a large and a small one, with `mendwire models test`. On 23 December 2026, `claude-sonnet-5-6` and `claude-haiku-5-5` both did all seven jobs right, for $0.16 and $0.01.

The rules that must hold are not in these files. Whatever a model says, Mendwire checks each proof, sets the priority, limits the cost, protects files, and keeps known kinds of keys out of issues and pull requests.
