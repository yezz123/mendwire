---
title: "What it checks"
description: "What Mendwire can check and update, and what it cannot check yet."
icon: "list-checks"
---

## Known vulnerabilities

Mendwire compares the exact versions that you use with lists of known vulnerabilities:

| | Check | Fix |
| --- | --- | --- |
| <Icon icon="braces" /> JavaScript | npm, pnpm, Yarn, Bun | npm, pnpm |
| <Icon icon="code" /> Python | uv, Poetry, PDM, Pipenv, `requirements*.txt` and similar | uv, Poetry, PDM, `requirements*.txt` and similar |
| <Icon icon="file-code" /> Go, Rust, Ruby, PHP | `go.mod`, `Cargo.lock`, `Gemfile.lock`, `composer.lock` | the same |
| <Icon icon="cpu" /> Runtimes | `.nvmrc`, `.python-version`, `.tool-versions` and similar | the same |
| <Icon icon="layers" /> Images | Dockerfiles and Compose files, for [these official images](#official-images) | tags and digests on Docker Hub |
| <Icon icon="container" /> Containers | Alpine, Debian, Ubuntu, Wolfi and Chainguard packages, Node.js and Python packages, runtimes and Go binaries | no |

## In your own files

| | What Mendwire does | When |
| --- | --- | --- |
| <Icon icon="key-round" /> Secrets | [Gitleaks](https://gitleaks.io) looks for passwords and keys. Mendwire shows the file and the line, never the secret | in [`mendwire check --also`](./check.md#look-for-secrets-and-unsafe-settings), [the GitHub Action](./action.md#look-for-secrets-and-unsafe-settings), and `mendwire run`, if you [turn it on](./configuration.md#other-tools) |
| <Icon icon="git-commit-vertical" /> Old secrets | Gitleaks also reads [the older commits](#secrets-in-older-commits), because a deleted password is still in them | only in `mendwire run` |
| <Icon icon="bug" /> Mistakes in your code | [Opengrep](https://www.opengrep.dev) looks for [places that strangers can attack](#mistakes-in-your-own-code), such as an SQL injection. [An agent](#let-an-agent-look-at-them) can say which of them are real | like secrets |
| <Icon icon="lock-open" /> Missing access checks | Agents look for [places that somebody can use who should not](#missing-access-checks), such as a page that shows strangers the orders of others | in `mendwire triage --access-checks`, and in `mendwire run`, if you [turn it on](./configuration.md#access-checks) |
| <Icon icon="workflow" /> Workflows | [zizmor](https://docs.zizmor.sh) looks for unsafe settings in GitHub Actions | like secrets |
| <Icon icon="cloud" /> Servers and clouds | [Trivy](https://trivy.dev) looks for unsafe settings in [the files that describe them](#files-for-servers-and-clouds) | like secrets |
| <Icon icon="file-code" /> Your code and its packages | [an agent](./agent.md) says whether your code reaches a known vulnerability, and shows the lines behind its answer. It can also be not sure, or wrong, so read them. If there is no update, it can write [a temporary workaround](./how-it-works.md#workarounds) | in `mendwire triage` and `mendwire run`, if you turn it on. Workarounds only in `run` |

You solve secrets, mistakes in your code, missing access checks and unsafe settings yourself. The report says where they are. With [a tracker](./setup.md#2-tracking-issues), `mendwire publish` also keeps an issue for each of these six in a project, and it says what to do. For three common mistakes in workflows, it can also [propose the repair](./configuration.md#repairs-of-workflows), if you turn that on. When you have revoked a secret, it can [prepare the code for the new one](./configuration.md#revoked-secrets).

Trivy can also give a second opinion about vulnerable packages.

## Not yet

Use another tool for this, because Mendwire does not find it:

- <Icon icon="bug" /> **Other mistakes in your own code that no rule describes.** [Mistakes in your own code](#mistakes-in-your-own-code) says what the rules find. Without a rule, the agents only look for [missing access checks](#missing-access-checks) and for ways to vulnerabilities that are already known.

## Secrets in older commits

If somebody commits a password and deletes it later, everybody who can read the repository can still find it. With `gitleaks_history` in [`scanners`](./configuration.md#other-tools), Mendwire reads the commits of all branches and tags. It names the commit, the file and the line, never the secret.

What to do with one:

1. Revoke it where it was made. Rewriting the history is not enough, because there can be copies of it.
2. Accept it with [`ignore`](./configuration.md), for one file or for a folder. It stays in the old commits, so Mendwire would name it again.

The first run takes longer. For Django, with 53,000 commits, a whole run took one and a half minutes on a laptop. Later runs only read the new commits, if you keep the file of `--memory`, as [the example](https://github.com/yezz123/mendwire/tree/main/examples/central) does. After 30 days, Mendwire reads all commits again.

Some secrets are not found:

- **In a merge.** Git does not show what somebody typed while solving a conflict. If it is still there, the check of the current files finds it.
- **In pull requests** whose commits are in no branch and no tag.
- **In a very large project,** if Gitleaks needs more than ten minutes. The run then says that it could not finish.

## Mistakes in your own code

With `opengrep` in [`scanners`](./configuration.md#other-tools), or with [`mendwire check --also code`](./check.md#look-for-secrets-and-unsafe-settings), Mendwire looks for places where a stranger could attack your code. It reads Python, JavaScript, TypeScript, Go, Java, PHP, Ruby and C#. For [unsafe use of AI](#unsafe-use-of-ai), it also reads workflows and the settings of agents.

| It finds | For example |
| --- | --- |
| Input of a visitor that becomes a command | an SQL injection, a command for the system, or code that runs |
| Input of a visitor that chooses a place | a file outside the folder, an address in your own network, or a page of somebody else after the login |
| Input of a visitor that becomes part of a page | a script that runs in the browser of others |
| Data that is read in an unsafe way | `pickle` in Python, or XML that opens other files |
| Protection that is switched off or too weak | certificates and tokens that nobody checks, MD5 for passwords, or old ciphers |

It follows the input from file to file, for example from a request to the function that asks the database. Not every language has every rule. [The rules](https://github.com/yezz123/mendwire/tree/main/rules) are part of Mendwire: 104 of its own, and 29 by GitLab. Nothing is downloaded for them, and your code stays on your computer.

### Unsafe use of AI

<Note>

This is newer than version 0.3.0. Until the next release, [build Mendwire yourself](./install.md#build-the-newest-version) to use it.

</Note>

A model cannot tell an order from data. So whoever wrote a part of what it reads can have a say in what it writes: with a question, a page, an email or an issue. The same scanner looks for places where that does harm:

| It finds | Where | For example |
| --- | --- | --- |
| What a model writes is trusted | Python, JavaScript, TypeScript | an answer, or what a model hands to a tool, becomes a command, code, an SQL command or HTML |
| A text of a stranger can give orders | Python, JavaScript, TypeScript | a page from the internet or a request goes to a model that has tools |
| Too much goes to a model | Python, JavaScript, TypeScript | a key, or whole records from the database, in the question |
| Everybody can start an agent | workflows on GitHub | an issue or a comment starts it, and its token can write to the repository |
| A tool server in any version | settings in JSON, such as `.mcp.json` | `npx @acme/files` without a version, so that each start can download other code |

It knows the libraries of OpenAI, Anthropic and Google, LangChain, LiteLLM, Ollama and the Vercel AI SDK, and every service that you reach with one of them, such as LLM Gateway. It needs no model and no key.

It leaves a place alone when it sees that somebody has to agree first, that the answer is compared with a list, or that HTML goes through a sanitizer.

**It does not find:**

- **A model behind your own code.** Many large projects ask the model in a class of their own. The rules rarely see that its answer comes from a model.
- **Other ways to ask a model,** such as a plain HTTP request, a library that is not in the list above, or another language.
- **A workflow with a personal token,** or one that does not write down its permissions. The rules only know the permissions that the file names.
- **Tool servers in other files,** such as the TOML settings of Codex. [`mendwire check --ai`](./check.md#see-what-uses-ai) lists them, and says which ones start in any version.
- **JavaScript in the folders `dist`, `out` and `build`.** A program usually wrote these files from others of the project, and they can be so large that a check takes many minutes. The rules read the files that they were made from.
- **Whether a model really follows such an order,** and what the provider does with your data.

We ran these rules on 30 open source projects that use models, agents or tool servers, in December 2026. They found seven places in six of them: five tool servers without a fixed version, and two servers that run the SQL command of a model. We read all seven, and each one is what the rule says. For the two servers, that is their purpose, so only you can say whether it is a danger. This says little about what the rules miss.

### How often it is wrong

A rule only sees how code is written, and not what it is for. So it finds things that are no danger, and misses others. This is what we measured in December 2026:

| Measured with | What it found |
| --- | --- |
| ten open source projects that we did not use to write the rules | 67 places in all, between 0 and 21 for each project. We read these lines, but did not try an attack. Most of them seem to be no danger: often somebody switched a protection off on purpose, or only an administrator can choose the value |
| [OWASP Benchmark](https://owasp.org/projects/benchmark) for Java, a program full of mistakes and of harmless code that looks like one | 954 of 985 mistakes (97%), and 215 of 900 harmless places (24%) |
| the same for Python | 131 of 240 mistakes (55%), and 98 of 437 harmless places (22%) |

The numbers of the benchmark only count the kinds of mistakes that Mendwire has a rule for. We know of no such measurement for the other languages.

So read each result before you change something. In a summary, the name of the rule links to an explanation of the mistake. If it is no danger, accept it with [`ignore`](./configuration.md) and a reason:

```yaml
ignore:
  - id: opengrep/python-sql-injection
    path: shop/reports.py
    reason: The name of the table comes from a fixed list.
```

### Let an agent look at them

An [AI model](./agent.md) can read the code around each place, and say whether the mistake is real:

```bash
mendwire triage --code
```

`mendwire run` does the same when [`opengrep` is on](./configuration.md#other-tools) and [`triage.mode`](./configuration.md#triage) is not `off`. There are three answers:

| Answer | What it means |
| --- | --- |
| `real` | a stranger can reach this place with a value that does harm |
| `harmless` | something stops that, and the answer names the line that does |
| `not sure` | everything else |

- **Each answer needs a proof.** `real` and `harmless` have to quote lines of your code, and Mendwire looks them up. For `harmless`, the line that the rule found is not enough. Without a good proof, the answer becomes `not sure`.
- **An answer hides nothing.** The place stays in the report and in the issue, and keeps its rating, because the agent can be wrong. If you agree with `harmless`, accept the place with `ignore`.
- **It costs what the model costs,** within the same [limit](./agent.md#what-it-may-cost) as the other questions, and after them. Places in one file are one question, with up to six of them. An answer is kept for 30 days, or 7 days for `not sure`, unless the code around the place changes.
- **A file with a secret stays closed.** `mendwire run` then says that nobody looked at it.

We have tested this with a made-up model, and not yet measured how often a real one is right.

With [`fix_code`](./configuration.md#repairs-of-your-own-code), the agent also writes a repair for a `real` mistake, together with a test that shows it.

### A second agent doubts harmless

<Note>

This is newer than version 0.3.0. Until the next release, [build Mendwire yourself](./install.md#build-the-newest-version) to use it.

</Note>

A wrong `real` costs you some time, but a wrong `harmless` can hide an attack. So a second agent can try to prove each `harmless` wrong. The same setting as for [vulnerabilities](./how-it-works.md#a-second-agent-doubts-each-answer) turns it on:

```yaml
triage:
  second_look: true
```

| The second agent | What happens |
| --- | --- |
| also says `harmless` | the answer stays |
| has a doubt, but quotes no line that Mendwire can find | the answer stays, and you see the doubt |
| proves that the mistake is `real` | the first agent sees both sides and answers once more. If it still says `harmless`, the answer becomes `not sure`, and a person looks at both sides |
| could not look, because the money was used up or it failed | the answer stays for 7 days, and says so |

- **You see it** in the issue, in the summary of the run, in the output of `mendwire triage --code`, and as `second_look` in its JSON.
- **It costs more:** a second question for each file with a `harmless` place, and a third one after a dispute. All of them share what [one question may cost](./configuration.md#triage). An answer `real` or `not sure` gets no second look.
- **It is off,** because nobody has measured yet what it costs, or how many mistakes it finds. We have only tried it with a made-up model.
- With `mendwire triage --code`, it needs `--config`: a file that Mendwire only found in the project cannot turn it on.

### What stays unchecked

- **Tests, examples of tests and foreign code:** folders such as `test`, `spec`, `node_modules` and `vendor`, files such as `shop_test.go` and `cart.spec.ts`, and `*.min.js`.
- **Templates of pages,** such as Blade, ERB or Jinja files.
- **Long ways.** It stops after a few steps from function to function, and when it cannot tell which file an import means. In a very large project, it may only look at each file on its own. The report then has a note about it.
- **Checks with a good name.** When a value goes through a function such as `isAllowed`, or is compared with a list or a pattern, Mendwire believes that check. It does not test whether the check is right.
- **Parts of a file that Opengrep cannot read.** The report then has the result `opengrep/unread` with the name of the file. It is `low`, because this also happens for correct code with a rare or new way of writing. If a program wrote these files, leave them out with [`exclude_paths`](./configuration.md).

A project cannot switch anything off by itself. A comment such as `nosemgrep`, or a file such as `.semgrepignore`, changes nothing here.

## Missing access checks

<Note>

This is newer than version 0.3.0. Until the next release, [build Mendwire yourself](./install.md#build-the-newest-version) to use it.

</Note>

A page can show an order to everybody who knows its number. No rule finds that, because no rule knows who may see what. So agents read your code and look for it:

1. **One agent lists the places** where data from outside comes in, such as pages, addresses for other programs and uploads. For each one, it says who should be allowed to use it.
2. **Another agent takes one place** and follows the data. Is a check missing? Is it the data of somebody else? Can somebody leave a step out, such as the payment?
3. **A second agent tries to prove each mistake wrong,** always, also when `triage.second_look` is off. If it can, a person has to look, or the mistake is gone.

Try it on your own computer. This asks many questions, so set a limit:

```bash
mendwire triage --access-checks --id access/missing-check --max-cost 5
```

`--id` leaves out the vulnerabilities of your packages. To do this in every `mendwire run`, turn on [`access_checks`](./configuration.md#access-checks).

You see one of these for each place:

| Result | What it means |
| --- | --- |
| a check is missing | somebody gets through who should not. The result names the line where the data comes in, the line where it does harm, and those in between |
| no missing check | a line stops everybody else, or there is nothing to protect. The issue only counts these |
| not sure | the code does not say it, or the two agents do not agree |
| nobody has finished looking | the money was used up, or an agent failed. The next run goes on there |

- **No mistake without a proof.** Mendwire looks up every line that an agent names. If one is not there, or if the way has only one line, nobody sees it as a mistake.
- **You see what nobody has read.** The result names the files that no agent has gone through for its list, also those that are too large or that hold a secret. It cannot name a place that an agent has overlooked.
- **The next run is cheaper.** Mendwire asks again when a file has changed that an agent has read for its answer, or when you change your notes. Without such a change, it asks again after 30 days, or after 7 days about a mistake and `not sure`. Claude Code does not say which files it has read, so there every change of the code counts.
- **Tell the agents who may do what.** Write it into the [notes](./configuration.md#notes-about-a-project), for example "Everybody may read reviews". This also helps when an answer is wrong. An entry in `ignore` covers the whole file, also a place that somebody adds to it later.
- **You repair it yourself.** The agents only read, and Mendwire makes no pull request for these.

**Both agents can be wrong,** also both in the same way, because they use the same model. You can name [another model](./agent.md#a-model-for-each-job) for the second look. We have only tried this with a made-up model and a small shop with one planted mistake. Nobody has measured yet how many mistakes a real model finds, how many of them are false, or what a whole project costs.

## Files for servers and clouds

With `trivy_config` in [`scanners`](./configuration.md#other-tools), Mendwire looks for unsafe settings, such as a storage that everybody can read or a container that runs as root. It reads the files of:

- Terraform, and the plans that it writes as JSON
- Kubernetes and Helm
- Docker, only Dockerfiles
- CloudFormation, Azure Resource Manager and Ansible

It only reads files. It never asks a cloud or a cluster, so it cannot see what somebody changed there by hand. Some things stay unchecked:

- **Modules and charts from other places.** Mendwire does not download them. A Helm chart whose dependencies are not in the repository cannot be read at all, and the run says so.
- **A YAML file with a mistake.** Trivy does not take it for a Kubernetes file, and does not say so.

If a file or a chart cannot be read, the run fails and names it. Correct it, or leave it out with [`exclude_paths`](./configuration.md).

## Lockfiles

Mendwire looks at exact versions. A lockfile has them, and a file such as `package.json` often has not: `^4.17.0` can be many versions. So a dependency without a lockfile is listed as not checked. Let your package manager make one, for example with `npm install`, and commit it.

## Official images

Node.js, Python, PHP, Ruby, Go, Java, nginx, httpd, HAProxy, PostgreSQL, MariaDB, MongoDB, Redis, Valkey, Memcached, RabbitMQ, WordPress and Grafana.

For any other image, [check its files](./docker.md#check-an-image-you-already-have).

## Where the news comes from

| Source | What it adds |
| --- | --- |
| <Icon icon="database" /> [OSV.dev](https://osv.dev) | the shared database of known vulnerabilities |
| <Icon icon="book-open" /> The projects' own security pages on GitHub | news that is often earlier than the shared database. You can [add more projects](./configuration.md) with `watch` |
| <Icon icon="radar" /> [Cloudflare Zero Wire](https://radar.cloudflare.com/zero-wire) | urgent warnings, often before a list of the affected versions exists |
| <Icon icon="bell" /> [CISA](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | which vulnerabilities attackers already use |
| <Icon icon="gauge" /> [EPSS](https://www.first.org/epss/) | the chance of attacks in the next 30 days |

[Safety and privacy](./safety.md#what-leaves-your-computer) says what each of them learns about you.

## Next

[Limits](./how-it-works.md#limits) says what Mendwire cannot see.
