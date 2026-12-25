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

The database holds what a team learned, and which pull requests of Mendwire people closed. What people wrote down about a project, a region or the organization stays in files beside `mendwire.yml`. [What the agents know](./memory.md) compares all of these.

## What is kept

| Kept | Never kept |
| --- | --- |
| the fact, a sentence of up to 300 characters | the line of code that shows it, only its hash |
| its kind, the name of the file, the number of the line, and the day | the code around it |
| the name of the repository | keys and passwords that Mendwire recognizes |
| of a pull request that a person closed: its address, the day, and [the reason](#what-people-decided) with the login of that person | what others wrote about it, except a title that somebody gave it |

[mem0](https://github.com/mem0ai/mem0) writes the facts, and adds an ID, a hash, the words of each text and a vector, a list of numbers that stands for these words. Only the search for [facts that repositories share](#facts-that-repositories-share) uses the vectors. No model and no other service sees the facts on the way.

An agent reads the texts that people wrote while it learns, and a fact can repeat a part of them. So whoever can read the database may read some of that too.

A fact lives for 90 days. When its line is gone from the code before that, it stays in the database, but no agent gets it. Each repository keeps its newest 200. One push can add 20 for each repository, the latest first. Decisions have room of their own: 20 for each repository.

## How it works

Four jobs share the work, and each has one kind of secret:

| Job | Command | Secret |
| --- | --- | --- |
| `memory` | `mendwire memory pull --output DIR` | `MENDWIRE_MEMORY_READ_URL` |
| `run` | `mendwire run` with `MENDWIRE_TEAM_MEMORY=DIR` | the model's key, the read token |
| `publish` | `mendwire publish --memory DECISIONS` | the token that can write to GitHub |
| `remember` | `mendwire memory push --input DIR --decisions DECISIONS` | `MENDWIRE_MEMORY_WRITE_URL` |

The `run` job executes the code of your projects and of everything they install. So it never gets an address of the database: `mendwire run`, `fix`, `triage` and `eval` refuse to start when one is set. The two `memory` commands read no project, and refuse to start with the token that can write to GitHub.

Between the jobs, the facts are in artifacts of the workflow. GitHub deletes them after a day. Until then, everybody who can read the repository can download them, so keep the repository private. That also holds for the summary of `remember`, which can show [facts](#facts-that-repositories-share) for as long as GitHub keeps the run.

When the database is down, the run goes on without facts, and its summary says so.

## What people decided

When you close a pull request of Mendwire without merging it, the agents of the next run know that. Write the reason in a comment, and they know that too:

> The update of `next` to `16.0.0` was closed without merging. `ana` wrote: "We stay on 15 until the new login is done."

`mendwire publish --memory DIR` writes these decisions into a folder, and `mendwire memory push --decisions DIR` makes those in the database the same. Take a new folder each time: when GitHub fails, the list of an earlier run would still be in an old one. Without the flag, `publish` asks GitHub for nothing more than before.

- **Which pull requests count:** those from a branch of Mendwire in the same repository that a person closed in the last 90 days, the latest 20 for each repository. None that an app or a bot closed, such as one that tidies up old ones. A new version changes the open pull request and closes none. A temporary workaround counts only with a reason, because people also close it when the real update is there.
- **What the reason is:** the last comment in the conversation by the person who closed the pull request, from one day before that or later. Whoever can close it has the right to decide, so what others write does not count. Neither does a comment on a line of the code, the text of a review, or a command for a bot, such as `/retest`. Quoted lines and hidden parts are left out, keys that Mendwire recognizes are cut out, and the whole text is one line of up to 300 characters.
- **Who gets them:** in a team, the lead and the helpers `judge` and `fix`. Each gets the two that are closest to its task, beside its other facts, with a link and the same warning. An agent that works alone gets none. Neither does a team that changes the code of a public repository, as [what the agents know](./memory.md) explains. An agent can repeat the reason in its own answer, which the issue shows. A decision proves nothing, and it stops no update. A closed pull request does that by itself, for its version.
- **How long:** 90 days after the day it was closed. When somebody opens the pull request again, the decision is gone after the next run. When the repository gets a new name, nothing changes until the configuration has it too, and `publish` says so. When the person who closed it writes another comment, that is the new reason.

Nobody has tried this on the real GitHub yet, only on a small copy of it that is made for tests.

GitHub shows what is written with a personal access token as written by its owner. So a pull request that a script of yours closes with such a token looks like one that a person closed.

`publish` reads all this last, in up to two minutes, and with at most 100 requests to GitHub for each repository. When it cannot read everything about a repository, it writes no file about it, and what the database knows stays as it is. The log has a warning, and the pull requests and issues are done all the same. In the mode `report` it reads none of this. The order of the repositories is another one each time, so that the same ones are not always too late.

On your own computer you need no database for it. Name the folder of the team, which `MENDWIRE_TEAM_MEMORY` can set, and the next command with a team gets the decisions from there. It reads them once, before it runs the code of any project, so that code cannot add one while the command works. But such code can write into the folder, and nothing shows that a decision is true: the next command believes what it finds. That is the same for a folder that a workflow keeps in a cache. With the four jobs above, the decisions of a run come from the database, and what a run writes does not get there.

## Facts that repositories share

After its work, `push` compares the facts of its repositories. Those are all in `mendwire.yml`, unless you name some with `--repository`. When at least three share one, the file of `--summary` lists it, ten at most:

> - entry, in `acme/api`, `acme/shop`, `acme/web`: Every route is behind the login of the gateway.

It is an idea for people, and changes nothing by itself. If it holds for all your projects, write it into [the file about the organization](./configuration.md#the-organization-and-the-regions), and every agent gets it. Look at the code first: an agent wrote the text, and project code could have written it as well.

A fact counts when the database has it for a day. So what one bad run has written is not in its own list, and you have a day to delete it. This is no more than a delay: what nobody deletes counts on the next day. A fact that a team notes again is as old as before.

pgvector compares the words of two facts of one kind, and not what they mean. Two count as alike from a score of 0.75, where 1 stands for the same words:

| Score | One fact | Another fact | |
| --- | --- | --- | --- |
| 0.87 | Handlers get the user from the header X-User-Id, which the gateway sets. | The handler reads the user from the header X-User-Id that the gateway sets. | listed |
| 0.75 | The tests run with `make test`, which starts Postgres in Docker. | Tests run with `make test`, and it starts a Postgres in Docker first. | listed |
| 0.91 | Every route is behind the login of the gateway. | No route is behind the login of the gateway. | listed, and the opposite |
| 0.70 | Every route is behind the login of the gateway. | Every request goes through the login of the gateway first. | missed |

The list shows one text for all its repositories, so read what the others say [in the database](#look-at-the-facts-and-delete-them).

This is the only place where Mendwire shows the text of a fact, and a fact can name something that not everybody may know. Everybody who can read the central repository can read the summary of its workflow. So keep that repository private, or leave out `--summary`: the log only has the number of these facts.

The comparison is no part of the push. It starts when the push is done and its numbers are in the summary, and gets what is left of the time, three minutes at most. When it does not finish, the summary says so, and the job is still green.

Each fact is compared with those of the same kind in all other repositories, and only the closest one of each counts. On a laptop, with 200 facts in each repository, this took 1 second for 20 repositories and 18 seconds for 78, or 60 when all facts were of one kind. Twice as many facts take four times as long, so with far more than 100 full repositories there may be no list. `mendwire-team` needed less than 200 MB.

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

5. **Take [the workflow](https://github.com/yezz123/mendwire/blob/main/examples/central-with-memory/.github/workflows/mendwire.yml)** in place of the one you have. It needs a release that has `mendwire publish --memory`, so name that one in all its `setup@` lines. When you change it later, change it everywhere: `mendwire` and `mendwire-team` have to come from the same version, and the workflow builds both from that line. If the certificate of your server is from an authority of its own, as in many clouds, save that authority's certificate next to `mendwire.yml`, and name it in `MENDWIRE_MEMORY_CA` in both jobs.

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

`pull` and `push` print one line for each repository, and never the text of a fact. `--summary FILE` writes the same as Markdown, and there `push` adds the [facts that repositories share](#facts-that-repositories-share). Decisions count like all other facts.

| Number | Counts |
| --- | --- |
| loaded | facts that the run gets |
| new | facts that were stored |
| replaced | those of the new ones that took the place of an older fact |
| known | facts that were there already |
| dropped | new facts over the limit of 20. They can come again with a later run |
| left out | facts in a wrong form, or too old |
| removed | the oldest facts of a repository that had more than 200, and decisions that are no longer true |

`push` only adds and replaces facts. One that is missing in the folder stays in the database. A new fact replaces an older one of the same kind that has the same text. When both are about the same file, backticks, spaces and the full stop at the end may differ too. Everything else counts: another word, another order, another comma, or `!=` in place of `==`. Mendwire does not understand the texts, so two facts that say one thing in different words both stay.

Decisions are different, because GitHub knows all of them. `push` makes those in the database the same as in the file that `publish` wrote about the repository. It also deletes: one that is missing in the file is about a pull request that is open again, too old, or not among the latest 20. Without a file about a repository, or without the folder, nobody knows what people decided. Then what is stored stays, and a line says so.

`push` only takes decisions from the folder of `--decisions`, which cannot be the one of `--input`. The folder of the run has some too, because `pull` put them there. They are not stored again, and a line says how many there were.

A command has two minutes, and 10 seconds more for each repository, but never more than 15 minutes. A `push` that runs out of time or loses its connection says which repositories are `not finished`, and fails. What it stored before stays. Run the failed job again within a day, while the artifact is there: facts that are stored already are then known.

Two pushes never work at the same time. The second one waits, and gives up shortly before its time is over. When a computer vanishes in the middle of a push, the server notices after two minutes.

## Look at the facts and delete them

Before you delete something, make sure that no run of the workflow is under way. It has a copy of the facts, and its `push` would bring them back.

Use `psql` as the administrator or as `mendwire_writer`. This shows what is known about a repository, whose name is in lower case here:

```sql
SELECT payload->>'learned', payload->>'kind', payload->>'data', coalesce(payload->>'file', payload->>'link')
FROM mendwire.facts WHERE payload->>'user_id' = 'repo:acme/web' ORDER BY 1;
```

A decision comes back with the next run, for as long as it counts on GitHub. To change what the agents read, write another comment there.

This forgets a repository, for example when you stop looking after it. Otherwise its last facts end by themselves, 90 days later:

```sql
DELETE FROM mendwire.facts WHERE payload->>'user_id' = 'repo:acme/web';
```

And this forgets everything:

```sql
TRUNCATE mendwire.facts;
```

Backups of the server still have the facts for as long as you keep them.

## What an attacker could still do

- **Code in the `run` job** can read the facts that this run got, about all repositories in `mendwire.yml`. It can also write wrong ones into the folder. `push` takes at most 20 for each repository, only in the right form, and only for repositories in `mendwire.yml`. Before an agent gets a fact, Mendwire looks its line up in the code, and a fact never counts as a proof. A wrong one can still waste an agent's time. It can also push out good ones: whoever fills the folder in ten runs in a row replaces all 200 facts of a repository. It can never add a decision: `push` takes them only from the job `publish`, whose artifact it finds by an ID that the `run` job does not have. It could write one into the folder of the run, but the other teams get only those that Mendwire read before the first project's code ran. In [a folder that stays](#what-people-decided), on your computer or in a cache, the next run would believe it.
- **Whoever can close a pull request of Mendwire** can put a text in front of the agents of that project. GitHub allows it to everybody with the role Triage or a higher one. The text is shown as a note that proves nothing and gives no instructions.
- **Whoever makes agents write the same in three repositories** gets a line into the summary, a day later at the earliest, where a person reads it. An address in it is no link. Nothing gets into the notes about the organization without a person.
- **Whoever can change the workflow** of the central repository can read its secrets. Only let people write there whom you trust with them.
- **Whoever has the reader's password** can read the facts about all repositories. They say where data comes in and which data is sensitive, and why people closed pull requests, but hold no code. With the writer's password they can also change them.

A login that ends by itself after some minutes is better than a password, and some clouds have one for their Postgres. A step before `mendwire memory` can get it and put it into the address. We have not tried this yet.
