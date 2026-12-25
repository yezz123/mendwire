---
title: "Follow the agents' steps"
sidebarTitle: "The agents' steps"
description: "See what each agent thought, which tools it used and why it created another one, in a service like LangSmith."
icon: "footprints"
---

<Note>

This is newer than version 0.2.0. Until the next release, [build Mendwire yourself](./install.md#build-the-newest-version) to use it.

</Note>

An answer alone does not tell you how an agent came to it. Mendwire can send every step to a service that shows it as a tree:

```
question: next
  triage-vulnerability: next
    lead
      lead: turn 1
      create_agent
        find-uses-1
          find-uses-1: turn 1
          search_files
          find-uses-1: turn 2
      lead: turn 2
      submit_answer
  Mendwire checks CVE-2026-1
  second-look: next
    lead
      lead: turn 1
      search_files
      lead: turn 2
      submit_answer
  Mendwire checks the doubt about CVE-2026-1
```

- **A turn** shows what was new for the model, what it answered, and its reasoning if the provider passes that on. Many do not. Claude Code gives a summary of it.
- **A tool** shows what the agent wanted from it, and what came out. For a new agent, that is also why it was needed.
- **A check** shows whether Mendwire took the answer, or what was wrong with its proof.
- **[The second look](./how-it-works.md#a-second-agent-doubts-each-answer)** is a job of its own, if you turn it on. After it, you see what Mendwire kept of the doubt. When both sides have a proof, the first job follows once more.
- Work that broke down, ran out of money or was stopped is there as well, with the reason.

It is off until you turn it on, and nothing else changes with it.

## What is sent

**Parts of your code leave your computer:** everything that the agents read and write, for the repositories that you name. Name only those whose code the service may have.

That is more than code. The agents also read [what you wrote down](./memory.md) about the project, your organization and your regions. With [a team](./team.md), they get the facts that it learned, and what people wrote when they closed a pull request, with their login.

Mendwire replaces keys and tokens that it recognizes with `[removed]`. It cannot recognize every secret, so this is no reason to name a repository with secrets in it. A long text is cut after 32,000 bytes.

Only the environment can turn it on. A `mendwire.yml` cannot, so nobody who changes one can send your code somewhere.

## Turn it on

This example uses [LangSmith](https://docs.langchain.com/langsmith/trace-with-opentelemetry). The steps are OpenTelemetry traces over HTTP in the binary form, so other services can take them too. Only the kind of each step and the notes on it have names that LangSmith made.

1. **Create a key** in LangSmith that can only send traces, and an agent with the name `mendwire`.

2. **Set three variables** in the terminal where you run Mendwire. This is the address for an account in the EU:

```bash
export MENDWIRE_TRACES=acme/web
export OTEL_EXPORTER_OTLP_ENDPOINT=https://eu.api.smith.langchain.com/otel
export OTEL_EXPORTER_OTLP_HEADERS="x-api-key=YOUR-KEY,Langsmith-Agent-Id=mendwire,Langsmith-Agent-Environment=local"
```

`MENDWIRE_TRACES` lists the repositories, with commas between them. There is no sign for all of them.

3. **Ask a question.** For a folder, say which repository it is:

```bash
mendwire triage path/to/web --repository acme/web
```

At the end, Mendwire says whether the steps were sent. `triage` and `run` send steps. `eval` does not.

## Good to know

- The steps of a question are sent when it is over, so you cannot watch it live. For that, there are [the dashboard](./dashboard.md) and [the terminal](./terminal.md).
- When the service does not answer, the work goes on, and Mendwire says at the end what is missing. It waits for at most 10 seconds.
- The address has to start with `https://`, except on your own computer.
- One question becomes one trace, however many agents work on it.
