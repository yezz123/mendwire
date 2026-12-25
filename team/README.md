# mendwire-team

This program lets several AI agents work on one job of Mendwire. Mendwire starts
it when [`team.enabled`](../docs/team.md) is set, and nobody else needs to. For
[`mendwire memory`](../docs/memory-database.md) it also moves what the agents learned from
and to a Postgres, because mem0 knows how to do that.

It is written in TypeScript for [Bun](https://bun.sh), with the
[OpenAI Agents SDK](https://github.com/openai/openai-agents-js) for the agents,
[mem0](https://github.com/mem0ai/mem0) to find the facts that fit a task,
[pg](https://node-postgres.com) for the database and
[Graphify](https://github.com/Graphify-Labs/graphify) for the graph of the code.
Any model can do the work, because Mendwire sends the requests.

```bash
bun install --frozen-lockfile
bun run check   # types
bun test
bun run build   # ../bin/mendwire-team
bun run build --release   # for every system of a release, into ../bin/team
```

From the top folder, `make team` builds the program, and `make test-team` also
runs it together with Mendwire. `make test-memory` does that with a real Postgres.

| File | What it does |
| --- | --- |
| `src/main.ts` | starts and ends the work |
| `src/protocol.ts` | talks to Mendwire |
| `src/team.ts` | the lead, and the agents that it creates |
| `src/model.ts` | gives the SDK a model that Mendwire asks |
| `src/memory.ts`, `src/embed.ts` | finds the facts from earlier runs that fit a task |
| `src/store.ts` | the facts in the database |
| `src/merge.ts` | decides which facts are new, and which ones they replace |
| `src/alike.ts` | finds the facts that several repositories share |
| `src/address.ts` | checks the address of the database, and says how to connect to it |
| `src/graph.ts` | the graph of the code |
| `roles/*.md` | what each agent is told |
| `build.ts`, `NOTICE.txt` | makes the program, and the list of licenses that goes with it |
| `vendor/better-sqlite3` | Bun's own SQLite, under the name that mem0 asks for; it waits for a lock |

## The protocol

Mendwire and this program send each other lines of JSON, over the standard input
and output. Messages for people go to the standard error.

The first line comes from Mendwire. It has the `version` of the protocol, which is
6, and the job: `skill`, `task`, `tools`, `changes` (the tools that change files),
`submit` (the tool that hands in an answer), `helpers` and `depth` (the most agents
and levels of them; 0 is no limit), `facts` (what is known about the project;
without a list, the team has no memory), `graph` and `scratch`. `src/protocol.ts`
explains each of them. The program ends when it does not know the version, so
update `mendwire` and `mendwire-team` together.

A fact has a `kind`, a `text`, and the `file` and `line` that show it. One of the kind
`decision` has a `link` in their place: the pull request that a person closed. The
program gets decisions, and can never `remember` one.

After that, the program asks and Mendwire answers. Every request has an `id`, and
its answer has the same one, so many can be open at once.

| `type` | What the program sends | What Mendwire answers |
| --- | --- | --- |
| `model` | `agent`, `messages`, `tools` with the agent's first request, and `from`: the `agent` and the `call` that gave it this work | `message`, the model's answer as it came, or `error` |
| `tool` | `agent`, `name`, `arguments`, `call` | `output` |
| `output` | `agent`, the `text` and the name of the `tool` that made it, from one of the program's own tools, and its `call` | `output`, which the agent may see |
| `remember` | a fact: `kind`, `text`, and the `file`, `line` and `quote` that show it; also `call` | `output`, or `error` with why the fact is not kept |
| `finish` | `arguments` of the answer and its `call`, or the last `text` | nothing, or `error` with what is missing |

A `call` names one use of a tool: the agent's turn and the place in it, as in `2.0`.
With it, a person can see [who created whom](../docs/traces.md).

The agent that has the job is called `lead`. When a request of the lead to the
model fails, Mendwire ends the program.

Mendwire never sends an API key. It counts the money and the turns of all agents
together, carries out every use of a file, checks the answer, and keeps the facts.
So a mistake here cannot get around those limits.

### The database

With the argument `memory`, the program does one thing and ends. It reads one line,
with the `version`, the `action` (`pull`, `push` or `share`), the `address` of the database,
`ca` (the certificate of its own authority), `limits`, `repositories` and `scratch`.
It writes one line, with what is known about each repository, or with the numbers of
what it stored. When a push ends too early, that line also has the `problem`, and only
the repositories that are done.

A repository in a push can be `decided`. Then its facts hold all decisions about it, and
the ones in the database become the same: a stored one that is missing goes. Without that,
nobody could read them, and the stored ones stay.

`share` lists the facts that several of the repositories have in common. Mendwire asks for
it in a start of its own after a push, so nothing that goes wrong there can hurt what is
stored. It changes nothing in the database. pgvector compares each fact that has been there
for a day with those of all other repositories, and gives back only the closest one of
each, because all pairs together once took more than 6 GB. `test/alike.test.ts` has the
examples for the score.

The address is only in that line. In the arguments or the environment, other
programs could see it. Errors never show it: `pg` and mem0 print it at times, so in
this mode nothing that they print gets out.
