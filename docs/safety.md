---
title: "Safety and privacy"
description: "What Mendwire may do, what it never does, and what leaves your computer."
icon: "lock"
---

## In short

- <Icon icon="user-check" /> **A person decides.** Mendwire never merges a pull request.
- <Icon icon="key-round" /> **Tokens and strangers' code stay apart.** The job that runs your projects cannot write to GitHub.
- <Icon icon="bot" /> **The agent is locked in.** It has no shell, no network and no GitHub token.
- <Icon icon="eye" /> **Your code stays with you**, unless you turn on the agent. Then your model reads parts of it.

## Two jobs

To install and test a project, a computer runs code from many strangers. Mendwire expects that some of it is hostile. So it splits the work:

| | `run` | `publish` |
| --- | --- | --- |
| Runs your projects' code | yes | no |
| Can write to GitHub | no | yes |
| Works with | your repositories | the saved results, which it does not trust |

`publish` takes the list of repositories and the mode from your configuration, not from the results. It commits through GitHub's API, so nothing from the project runs there either.

It refuses all results when they list a repository twice, name a tool that Mendwire does not run, or are too large: 256 MB for the list, and 32 MB for each change. It also refuses an update when its package, version or vulnerability is more than one plain word. GitHub finds commands in titles and commit messages: `[skip ci]` would stop the project's own checks.

For a [missing access check](./what-it-checks.md#missing-access-checks), `publish` wants the whole proof and the second look, and only your configuration decides whether there is an issue. But it has no copy of the project to look up the lines again. So hostile code in `run` could still invent such a mistake, or hide one. Read the lines before you change something.

The label `triage` works in two jobs as well: one asks the agent, the other writes the comment.

A [team of agents](./team.md) can keep what it learned in [a database](./memory-database.md). That takes two more jobs, one before `run` and one after it, with the same idea: the job with project code never gets the address of the database, and nobody trusts what it hands over. The jobs with the address run no project code, and cannot write to GitHub. What [people decided](./memory-database.md#what-people-decided) about pull requests goes from `publish` to the last job, so project code cannot invent a decision there.

### Files that it never changes

Some files take effect before anybody has read the change. Mendwire calls them protected, and updates hardly ever need one:

- files of CI services, Git hooks, editors and agents
- settings of Git and of package managers, such as `.npmrc`
- `CODEOWNERS` and Mendwire's own configuration

`publish` refuses a change to one of them. It also refuses a change that adds a link, a submodule or an executable file, or that turns a link into a file. `run` leaves such an update to a person, and its summary says so. [This list](https://github.com/yezz123/mendwire/blob/main/internal/bundle/protect.go) has all names.

### The exception for workflows

If you turn on [`fix_workflows`](./configuration.md#repairs-of-workflows), Mendwire may change files in `.github/workflows`, and only there. Updates of packages still cannot. GitHub can run a changed workflow as soon as its branch exists, before anybody has read it. So the exception is small:

- There are three repairs: fix an action to a commit, keep the key out of the checkout, and take permissions away. None of them adds a step or gives a workflow more rights.
- A fixed rule makes each repair. No model writes a workflow.
- `run` makes the repairs before any code of the project runs, and asks zizmor again. If a problem that it repaired is still there, there is a new one, or zizmor cannot read the file, it is left alone. Other problems of the file can stay, and are in the issue.
- The results only say which problem is in which line. `publish` makes the repairs again from the project's own files, and stops if anything differs from what `run` has checked. It cannot ask zizmor itself. So if an attacker controlled the `run` job, one of the three repairs could be proposed without that check, but nothing else.
- The pull request is a draft, and becomes one again when Mendwire changes it. Free private repositories have no drafts, so there it is a normal one. Mendwire never merges it.
- Only your central configuration can turn this on. A project cannot do it for itself.

**What the permission allows.** GitHub has its own permission for workflows. Whoever has a token with it, and with write access to contents, can put any workflow on a branch, and GitHub then runs it with the secrets of that repository. When Mendwire asks your GitHub App for a token itself, it gets one with this permission only for these pull requests. But the app itself has the permission from the beginning, so whoever has the key of the app can use it. `mendwire access create-app --workflows=false` makes an app without it. A token that you save as `MENDWIRE_WRITE_TOKEN` has it all the time. So give it to a token only if you use the option, and only for the repositories in `mendwire.yml`.

### Leaked secrets

Mendwire can take [a revoked secret](./configuration.md#revoked-secrets) out of the code. A pull request about a secret shows everybody who can read it where to look. So the rules are strict:

- Nothing happens before a person says in the central configuration that the secret is revoked. Mendwire cannot check whether that is true. A project cannot say it for itself.
- A public repository gets no pull request. The same is true when Mendwire cannot find out whether it is public.
- No title, text, branch, commit message, issue, log or saved result has the secret. But the pull request shows the old line, as every change on GitHub does, and the history of the repository keeps it. This is why the secret has to be revoked first.
- The results of `run` only name the file, the line and the column. `publish` makes the change again, and only replaces a text that is in the line and the commit that you named. If that line has more than one text, an attacker who controls the `run` job could choose the wrong one. The pull request then asks you to look.
- `run` makes the change before any code of the project runs, and asks Gitleaks again. If it still finds the secret or a new one, nothing is proposed. Then `run` takes the change back.
- No model writes the change, and the agent cannot open a file with a secret.
- The pull request is a draft, and Mendwire never merges it. Free private repositories have no drafts, so there it is a normal one.

### Repairs of your own code

With [`fix_code`](./configuration.md#repairs-of-your-own-code), a model writes a change to your code. So Mendwire does not believe what the model says about it:

- `run` tests the change and asks Opengrep again. A comment such as `nosemgrep` does not help, and neither does moving the code to a folder that Opengrep leaves out.
- `publish` makes the change in a fresh copy of the project. It refuses one that touches a protected file, a list of packages, a test that was there before, or a file that Opengrep leaves out, and one without a new test. It also refuses a repair of a rule that Mendwire does not have, or of a place that no agent called real.
- It cannot run the tests or Opengrep itself. So if hostile code controlled the `run` job, it could propose another change to your code, as it could with an update. It would still be a draft that nobody has merged.
- A public repository gets no pull request. The same is true when Mendwire cannot find out whether it is public.
- The title and the commit message have only names that Mendwire knows or that are one plain word.

## What the agent may do

For triage, to judge mistakes in your own code, and to look for missing access checks, the agent can only read the files of the project. For repairs, it can also edit them, but not run anything: Mendwire runs the tests. A text that tries to trick it can only change an answer: Mendwire checks the proof, fixed rules set the priority, and nothing gets closed or merged.

A lead that [plans a run](./plan.md) opens no file and changes nothing. It chooses from a list of jobs that Mendwire makes, and cannot delay what attackers already use.

You can let expensive or delicate jobs [wait for your yes](./steer.md), and stop a single agent. Only the terminal that started a run can do that. No page in a browser and no text in a project can say yes for you.

The file of [`--memory`](./commands.md#run) can hold changes of the agent from a run that was stopped, with parts of your code. Keep it as private as the code. Mendwire tests each of these changes again, and refuses the same files as always. The file of `--packages`, for [news](./news.md), names every package that your projects use, and their vulnerabilities. No code is in it.

[What the agent sees](./agent.md#what-the-agent-sees) lists what it gets to read.

**Your corrections cannot be forged by a project.** [A comment that corrects an answer](./memory.md#when-an-answer-is-wrong) only counts when GitHub says that its author may change the repository with the issues. Mendwire reads it from GitHub each time and never takes it from the results of `run`, or from the text of an issue. The job that runs code of your projects gets a file with the corrections, and no access to issues. Somebody who controls that job can read this file, and can make the agent ignore it. But `publish` reads the comments again, and does not lower a priority when a person has said "affected".

**Only people who may push can ask for a change.** When you [ask for something in a pull request](./how-it-works.md#when-you-want-something-else), `run` and `publish` each ask GitHub who wrote it, and whether that person may change the code. `publish` does nothing when nobody has asked, whatever the results of `run` say. It only adds a commit on top of the one that you saw, and never overwrites a push. Your words can change what the agent does to the code of this pull request, but none of the rules above.

## What other agents may ask

[Another coding agent](./other-agents.md) can ask Mendwire about your project, when you turn that on. Nobody can know whether a text has tricked that agent, so Mendwire treats its questions like those of a stranger:

- It only opens the folders that you allowed, and what is below them. A link that leads out of them is not followed, also when somebody puts it there in the middle of a question. The answer is the same for a folder that is closed and for one that does not exist.
- Two things can be outside of these folders. Git reads the repository that a folder belongs to. And when [the journal](./dashboard.md#the-journal) is on, Mendwire looks through all of it for earlier answers, and passes on only those about the same folder.
- No question can change a file, run code of the project, or start an AI model or another tool. Mendwire only starts Git, to read older versions of the files.
- A `mendwire.yml` in the project can hide something from a check, as it can for `mendwire check`. The answer then says what was accepted or not checked.
- It listens to the program that started it, and opens no port.

## What you should do

- <Icon icon="eye" /> **Read every pull request** before you merge it, above all changes by the agent.
- <Icon icon="key-round" /> **Give `run` only a token that can read.** The tests run beside this token and the key of your model, and hostile code could look for them.
- <Icon icon="coins" /> **Give the model's key a low spending limit**, for the same reason. [Mendwire's own limit for a month](./agent.md#a-limit-for-each-month) does not replace it: `run` says what it cost, so hostile code in a test could report less.
- <Icon icon="folder-git-2" /> **Keep the central repository private.** Its issues show which projects are vulnerable.

Mendwire stops what a test leaves running, except on Windows, and never uses the token in a folder where tests ran. But hostile code can hide from that. The write token may reach more, because `publish` runs no project code.

## What leaves your computer

| Service | Receives |
| --- | --- |
| OSV.dev | names and versions of packages and runtimes, except `private_packages`. Also those that [another agent](./other-agents.md) asks about |
| GitHub | which advisories, repositories and pull requests are read. In a private repository, also [the journal of a workflow](./dashboard.md#runs-on-github), if you turn that on |
| Cloudflare Radar, CISA, epss.empiricalsecurity.com | nothing about you: public pages and files are downloaded whole |
| cveawg.mitre.org | which CVE records are read: those of urgent threats to the runtimes you use |
| Docker Hub | the image tags that an update would use |
| Package registries | what the package managers send during an update. Set `GOPRIVATE` for private Go modules, or Go asks public servers about them |
| ghcr.io, and for Opengrep github.com | nothing about you: the other tools and Trivy's list, if you turn them on |
| Whoever runs your [model](./agent.md), and [every other one](./agent.md#a-model-for-each-job) that you name: Anthropic, LLM Gateway and the provider behind it, or your own | the files the agent reads and [what you wrote down for it](./memory.md), and only when it is on. With [a team](./team.md), also the facts it learned about the project, and what people wrote when they closed a pull request, with their login. With [a plan](./plan.md), also a list of your repositories in one request, with their vulnerabilities |
| Your own [database](./memory-database.md), if you set one up | the facts that a team learned, with the names of the repositories and files, and what people wrote when they closed a pull request, with their login |
| The service that you chose for [the agents' steps](./traces.md), if you turn that on | everything that the agents read and write, for the repositories that you name. That is also what you wrote down for them, and with a team what the row about the model says |

Mendwire itself collects nothing about you. To keep the name of a package out of all requests, add it to `private_packages` in [the configuration](./configuration.md). Mendwire then does not check it.

## Found a security hole in Mendwire?

Please do not open an issue. [Report it in private](https://github.com/yezz123/mendwire/security/advisories/new).
