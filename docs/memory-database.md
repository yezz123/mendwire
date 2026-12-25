---
title: "A memory in a database"
sidebarTitle: "Memory in a database"
description: "Keep what a team of agents learned from one workflow run to the next."
icon: "database"
---

A [team of agents](./team.md#what-it-remembers) notes facts about each repository, so that the next job does not start from nothing. On your computer they stay in a folder. In a GitHub workflow that folder is gone after the run. With a Postgres that has [pgvector](https://github.com/pgvector/pgvector), the facts survive.

<Note>

The memory in a database is newer than version 0.2.0. Until the next release, [build Mendwire yourself](./install.md#build-the-newest-version) to use it.

</Note>

You only need this for a team that works in a workflow. Without a database, everything works as before.

The database only holds what a team learned. What people wrote down about a project, a region or the organization stays in files beside `mendwire.yml`. [What the agents know](./memory.md) compares all of these.

## What is kept

| Kept | Never kept |
| --- | --- |
| the fact, a sentence of up to 300 characters | the line of code that shows it, only its hash |
| its kind, the name of the file, the number of the line, and the day | the code around it |
| the name of the repository | keys and passwords that Mendwire recognizes |

[mem0](https://github.com/mem0ai/mem0) writes the facts, and adds an ID, a hash, the words of each text and a vector, a list of numbers that stands for these words. Nothing searches with the vectors yet. No model and no other service sees the facts on the way.

An agent reads the texts that people wrote while it learns, and a fact can repeat a part of them. So whoever can read the database may read some of that too.

A fact lives for 90 days. When its line is gone from the code before that, it stays in the database, but no agent gets it. Each repository keeps its newest 200. One push can add 20 for each repository, the latest first.

## How it works

Four jobs share the work, and each has one kind of secret:

| Job | Command | Secret |
| --- | --- | --- |
| `memory` | `mendwire memory pull --output DIR` | `MENDWIRE_MEMORY_READ_URL` |
| `run` | `mendwire run` with `MENDWIRE_TEAM_MEMORY=DIR` | the model's key, the read token |
| `publish` | `mendwire publish` | the token that can write to GitHub |
| `remember` | `mendwire memory push --input DIR` | `MENDWIRE_MEMORY_WRITE_URL` |

The `run` job executes the code of your projects and of everything they install. So it never gets an address of the database: `mendwire run`, `fix`, `triage` and `eval` refuse to start when one is set. The two `memory` commands read no project, and refuse to start with the token that can write to GitHub.

Between the jobs, the facts are in an artifact of the workflow. GitHub deletes it after a day. Until then, everybody who can read the repository can download it, so keep the repository private.

When the database is down, the run goes on without facts, and its summary says so.

## Set it up

1. **Get a Postgres** with the extension `vector`, best a server without other data. Many clouds have both. It needs a certificate, because Mendwire only connects with encryption and checks the name of the server. Let the server refuse all connections without encryption as well. GitHub's own runners have no fixed address, so they must be able to reach it.

2. **Make a database of its own** for the facts, as an administrator who may create roles and extensions. Then run [this SQL](https://github.com/yezz123/mendwire/blob/main/examples/central-with-memory/memory.sql) in it, once. It creates a user who can only read the facts, and one who can write them. Afterwards only these two, the database's owner and a superuser can connect to this database:

```bash
export PGSSLMODE=verify-full PGSSLROOTCERT=ca.crt
psql --host db.example.com --username admin --dbname postgres --command 'CREATE DATABASE mendwire'
psql --host db.example.com --username admin --dbname mendwire --file memory.sql
```

`ca.crt` is the certificate of the authority that signed for your server. If that is a public one, `PGSSLROOTCERT=system` works too, with `psql` 16 or newer.

3. **Give both users a password.** This asks for it, and only sends its hash:

```bash
psql --host db.example.com --username admin --dbname mendwire \
  --command '\password mendwire_reader' --command '\password mendwire_writer'
```

4. **Save both addresses** as secrets of your [central repository](./setup.md), `MENDWIRE_MEMORY_READ_URL` for the reader and `MENDWIRE_MEMORY_WRITE_URL` for the writer. In a password, write every special character as a code, such as `%40` for `@`:

```text
postgres://mendwire_reader:PASSWORD@db.example.com:5432/mendwire
postgres://mendwire_writer:PASSWORD@db.example.com:5432/mendwire
```

5. **Take [the workflow](https://github.com/yezz123/mendwire/blob/main/examples/central-with-memory/.github/workflows/mendwire.yml)** in place of the one you have. It needs a release that has `mendwire memory`, so name that one in all its `setup@` lines. If the certificate of your server is from an authority of its own, as in many clouds, save that authority's certificate next to `mendwire.yml`, and name it in `MENDWIRE_MEMORY_CA` in both jobs.

6. **Turn the team on** in `mendwire.yml`. Only [triage](./configuration.md#triage) learns facts, so it has to be on too, with a model that has [its provider in front](./agent.md#choose-a-model):

```yaml
team:
  enabled: true
triage:
  mode: watch
  model: llmgateway/glm-5.4
```

The first run finds an empty database. The summary of its job `remember` says how many facts it stored, and the next run starts with them.

## The address

It needs a user, a password, a host and a database. The host must be a name, because a certificate says nothing about an IP address. The only parameter that it can have is `sslmode=verify-full`, which is always on. Anything else could turn the checks off, and is refused.

Besides public authorities and the one in `MENDWIRE_MEMORY_CA`, Mendwire trusts those that `SSL_CERT_FILE` and `NODE_EXTRA_CA_CERTS` name on your computer. No error shows the address or a part of it.

## What the numbers mean

`pull` and `push` print one line for each repository, and never the text of a fact. `--summary FILE` writes the same as Markdown.

| Number | Counts |
| --- | --- |
| loaded | facts that the run gets |
| new | facts that were stored |
| replaced | those of the new ones that took the place of an older fact |
| known | facts that were there already |
| dropped | new facts over the limit of 20. They can come again with a later run |
| left out | facts in a wrong form, or too old |
| removed | the oldest facts of a repository that had more than 200 |

`push` only adds and replaces. A fact that is missing in the folder stays in the database. A new fact replaces an older one of the same kind that has the same text. When both are about the same file, backticks, spaces and the full stop at the end may differ too. Everything else counts: another word, another order, another comma, or `!=` in place of `==`. Mendwire does not understand the texts, so two facts that say one thing in different words both stay.

A command has two minutes, and 10 seconds more for each repository, but never more than 15 minutes. A `push` that runs out of time or loses its connection says which repositories are `not finished`, and fails. What it stored before stays. Run the failed job again within a day, while the artifact is there: facts that are stored already are then known.

Two pushes never work at the same time. The second one waits, and gives up shortly before its time is over. When a computer vanishes in the middle of a push, the server notices after two minutes.

## Look at the facts and delete them

Before you delete something, make sure that no run of the workflow is under way. It has a copy of the facts, and its `push` would bring them back.

Use `psql` as the administrator or as `mendwire_writer`. This shows what is known about a repository, whose name is in lower case here:

```sql
SELECT payload->>'learned', payload->>'kind', payload->>'data', payload->>'file'
FROM mendwire.facts WHERE payload->>'user_id' = 'repo:acme/web' ORDER BY 1;
```

This forgets it, for example when you stop looking after the repository. Otherwise its last facts end by themselves, 90 days later:

```sql
DELETE FROM mendwire.facts WHERE payload->>'user_id' = 'repo:acme/web';
```

And this forgets everything:

```sql
TRUNCATE mendwire.facts;
```

Backups of the server still have the facts for as long as you keep them.

## What an attacker could still do

- **Code in the `run` job** can read the facts that this run got, about all repositories in `mendwire.yml`. It can also write wrong ones into the folder. `push` takes at most 20 for each repository, only in the right form, and only for repositories in `mendwire.yml`. Before an agent gets a fact, Mendwire looks its line up in the code, and a fact never counts as a proof. A wrong one can still waste an agent's time. It can also push out good ones: whoever fills the folder in ten runs in a row replaces all 200 facts of a repository.
- **Whoever can change the workflow** of the central repository can read its secrets. Only let people write there whom you trust with them.
- **Whoever has the reader's password** can read the facts about all repositories. They say where data comes in and which data is sensitive, but hold no code. With the writer's password they can also change them.

A login that ends by itself after some minutes is better than a password, and some clouds have one for their Postgres. A step before `mendwire memory` can get it and put it into the address. We have not tried this yet.
