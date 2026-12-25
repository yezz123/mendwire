---
title: "The dashboard"
sidebarTitle: "Dashboard"
description: "See the work, the cost and what waits for you, on a page on your own computer."
icon: "layout-dashboard"
---

<Note>

The dashboard is newer than version 0.2.0. Until the next release, [build Mendwire yourself](./install.md#build-the-newest-version) to use it.

</Note>

The dashboard is a page on your own computer that shows what Mendwire does there: what it costs, how far the agents are, which pull requests are open, and what waits for you. You do not need it. Every command works the same without it.

Do you like a terminal more? [`mendwire tui`](./terminal.md) shows the same there.

![The overview: what waits for you, open pull requests, cost and tokens of the week, and a team of agents at work. The data is invented.](./dashboard/overview-light.webp)

## Open it

1. **Start it** in the folder with your `mendwire.yml`, or anywhere without one. The page opens in your browser, and stays until you stop the command:

```bash
mendwire dashboard
```

2. **Work as always**, in another terminal. The page follows along.

`--port` changes the port, and `--no-browser` only prints the address.

The page is a part of each release. A program from `go install` or `make build` does not have it. For that one, build the page in a clone of this repository, with [Bun](https://bun.sh):

```bash
make build dashboard
```

If you then move the program, move the folder `mendwire-dashboard` with it, or name that folder in `MENDWIRE_DASHBOARD`.

## What it shows

| Page | Shows |
| --- | --- |
| <Icon icon="layout-dashboard" /> Overview | the most important parts of the others |
| <Icon icon="hourglass" /> Blockers | everything that waits for you, what stops work first, and what to do about it |
| <Icon icon="scale" /> Triage | the last answer about each vulnerability, with its reason and proof, [the problems in your own files](#problems-in-your-own-files), and the open issues of the tracker |
| <Icon icon="git-pull-request" /> Pull requests | the open ones of Mendwire with their checks, the updates of the last run, and the workflow runs |
| <Icon icon="play" /> Runs | every command on this computer, with its time, cost and result |
| <Icon icon="bot" /> Agents | who works on what, how many tokens each agent used, and how much of the budget is left |
| <Icon icon="coins" /> Usage | tokens and cost by day, model and kind of work |
| <Icon icon="file-text" /> Logs | the messages of all commands, with a search |
| <Icon icon="key-round" /> Access | what Mendwire can reach, the same as `mendwire access`, and a button that creates [a GitHub App](./setup.md#a-github-app-instead-of-tokens) |

![The page about usage: cost by day and model for 30 days. The data is invented.](./dashboard/usage-light.webp)

Pull requests, issues and workflow runs come from GitHub, for the repositories in `mendwire.yml`. All the rest comes from this computer. So the page does not show what agents used in a workflow on GitHub.

A model without a price is shown as "unknown", and a sum with one as "$1.50+", because it was more. Add [the price](./agent.md#add-your-own-provider), or 0 if the model is free.

### Problems in your own files

The page Triage also lists secrets, unsafe workflows, unsafe server settings and unsafe code, the most severe first. It says where each one is, and links to the page that explains it. The secret itself is never there.

They come from the commands on this computer that looked for them:

- `mendwire check --also secrets,workflows,infrastructure,code`, [in one project](./check.md#look-for-secrets-and-unsafe-settings)
- `mendwire run`, with [the scanners in your `mendwire.yml`](./what-it-checks.md)

A problem goes away when a later check looked at all files again and did not find it. If a tool could not finish, the older problems stay, because nobody knows. A check with `--baseline` only looks for what is new, so it changes nothing here.

## The journal

The first start of the dashboard turns on a journal, and [`mendwire tui`](./terminal.md) asks if you want one. From then on, commands on this computer write down what they do. Without either, there is no journal.

- **What is in it:** names of repositories, packages, folders and files, where a secret, an unsafe setting or a mistake in the code is, numbers, the messages of the commands, and the answers of the agents with their reasons. A reason can describe private code, or repeat [what a person decided](./memory-database.md#what-people-decided), so treat the journal like the code itself.
- **What is not:** prompts, lines of your code, keys, and the secrets that a check finds. `mendwire memory` writes nothing into it, because it holds the address of [a database](./memory-database.md).
- **What an eval leaves out:** the packages, the files and why something failed, because people who tune the agent should not see the [held-out questions](./eval.md). The repositories, the models, the tokens and the costs stay. The terminal still says why something failed, but not for a held-out question.
- **Where it is:** in the folder `mendwire/journal` in your user's cache folder. Only your user can read it. Nothing sends it anywhere.
- **How long it stays:** 90 days, and never more than 1,000 commands.

This deletes the journal and turns it off:

```bash
mendwire dashboard --forget
```

`MENDWIRE_JOURNAL` names another folder and turns the journal on there, also without the dashboard. `MENDWIRE_JOURNAL=off` turns it off for a command.

## Who can open it

Only your own computer can reach the page, and only with the address that the command prints. That address holds a new key at every start, so other pages in your browser cannot read along. Do not share it.

The page only reads. It gets no keys and no tokens, only whether they are there. It cannot start a run, change a limit or turn on the agents. The one thing it can begin is a new GitHub App, and you confirm that on GitHub.

## Change the page

The page is in the folder `dashboard`, written with Next.js, shadcn/ui and Motion. This shows it with invented data, without Mendwire:

```bash
cd dashboard && bun install --frozen-lockfile --ignore-scripts && bun run build && bun run sample
```

`make test-dashboard` checks the page, alone, behind Mendwire and as a part of it. Parts of it come from others, and [a notice](https://github.com/yezz123/mendwire/blob/main/dashboard/NOTICE.md) says which. Use only invented data in pictures.
