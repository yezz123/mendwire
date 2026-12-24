# mendwire-team

This program lets several AI agents work on one job of Mendwire. Mendwire starts
it when [`team.enabled`](../docs/team.md) is set, and nobody else needs to.

It is written in TypeScript for [Bun](https://bun.sh), with the
[OpenAI Agents SDK](https://github.com/openai/openai-agents-js) for the agents,
[mem0](https://github.com/mem0ai/mem0) to find the facts that fit a task and
[Graphify](https://github.com/Graphify-Labs/graphify) for the graph of the code.
Any model can do the work, because Mendwire sends the requests.

```bash
bun install --frozen-lockfile
bun run check   # types
bun test
bun run build   # ../bin/mendwire-team
```

From the top folder, `make team` builds the program, and `make test-team` also
runs it together with Mendwire.

| File | What it does |
| --- | --- |
| `src/main.ts` | starts and ends the work |
| `src/protocol.ts` | talks to Mendwire |
| `src/team.ts` | the lead, its helpers and their limits |
| `src/model.ts` | gives the SDK a model that Mendwire asks |
| `src/memory.ts`, `src/embed.ts` | finds the facts from earlier runs that fit a task |
| `src/graph.ts` | the graph of the code |
| `roles/*.md` | what each agent is told |
| `vendor/better-sqlite3` | Bun's own SQLite, under the name that mem0 asks for; it waits for a lock |

## The protocol

Mendwire and this program send each other lines of JSON, over the standard input
and output. Messages for people go to the standard error.

The first line comes from Mendwire. It has the `version` of the protocol, which is
3, and the job: `skill`, `task`, `tools`, `changes` (the tools that change files),
`submit` (the tool that hands in an answer), `helpers`, `depth`, `facts` (what is
known about the project; without a list, the team has no memory), `graph` and
`scratch`. `src/protocol.ts` explains each of them. The program ends when it does
not know the version.

After that, the program asks and Mendwire answers. Every request has an `id`, and
its answer has the same one, so many can be open at once.

| `type` | What the program sends | What Mendwire answers |
| --- | --- | --- |
| `model` | `agent`, `messages`, and `tools` with the agent's first request | `message`, the model's answer as it came, or `error` |
| `tool` | `agent`, `name`, `arguments` | `output` |
| `output` | `agent`, the `text` and the name of the `tool` that made it, from one of the program's own tools | `output`, which the agent may see |
| `remember` | a fact: `kind`, `text`, and the `file`, `line` and `quote` that show it | `output`, or `error` with why the fact is not kept |
| `finish` | `arguments` of the answer or the last `text` | nothing, or `error` with what is missing |

The agent that has the job is called `lead`. When a request of the lead to the
model fails, Mendwire ends the program.

Mendwire never sends an API key. It counts the money and the turns of all agents
together, carries out every use of a file, checks the answer, and keeps the facts.
So a mistake here cannot get around those limits.
