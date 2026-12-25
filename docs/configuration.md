---
title: "Configuration"
description: "Every option in mendwire.yml, with its default, and every environment variable."
icon: "settings"
---

Mendwire reads `mendwire.yml`. The central repository has one with `repositories`, and a project can have its own for `check` and `fix`. Only `version` is required. This finds typing mistakes:

```bash
mendwire config validate
```

These are the defaults, except for the lists, which are empty by default:

```yaml
version: 1

mode: report            # or pull-request
fail_on: high           # low, medium, high or critical
ignore_unfixed: false   # true: do not count vulnerabilities without a fix

sources:
  osv: true
  zero_wire: true
  vendor: true
  kev: true             # mark what CISA lists as used by attackers
  epss: true            # add the chance of attacks in the next 30 days

# More repositories whose own advisories to read. Mendwire already follows
# several popular ones, such as Next.js, React, Django and FastAPI.
watch:
  - repository: acme/sdk
    ecosystem: npm      # or PyPI, Go, crates.io, RubyGems, Packagist, written like this
    packages: ["@acme/sdk", "@acme/sdk-*"]

# Names that are never sent to an outside service. They are not checked.
private_packages: ["@acme/internal-*"]

# Paths to leave out, from the root of the project and without ./. Installed packages
# and built files, such as those in node_modules, are always left out.
exclude_paths: ["examples/**"]

# Groups of development packages that you deploy. All others count as development.
# The names are those of the dependency groups in uv and Poetry, devDependencies for
# npm, pnpm, Bun and Yarn, dev-packages for Pipenv, and require-dev for Composer.
production_groups: [worker]

ignore:
  - id: CVE-2026-12345
    package: lodash     # optional, only for vulnerabilities
    repository: acme/web # optional; without it, the entry counts everywhere
    reason: We never call the affected function.
    until: 2027-03-31   # optional; the finding comes back after this day
  - id: zizmor/artipacked # a rule of Gitleaks, Opengrep, zizmor or Trivy
    path: .github/workflows/docs.yml # optional, only for such rules
    reason: This workflow has no secrets.

# Leaked secrets that no longer work, so that Mendwire may prepare the code for new
# ones. "Revoked secrets" below shows an entry.
revoked: []

repositories:
  - name: acme/web
    branch: main        # default: the repository's default branch
    test: [npm ci, npm test] # what a command leaves running is stopped when it ends
    owner: sam          # GitHub user who gets the new issues
    notes: notes/web.md # facts for the agent; see "Notes about a project"
    regions: []         # where it is deployed; see "The organization and the regions"
    answers: ""         # file with true answers for the eval, like answers/web.json; see "The eval"
    exclude_paths: []
    production_groups: []

organization:           # facts about all projects; see "The organization and the regions"
  notes: ""             # for example notes/organization.md
# regions:              # places where projects run; the same section has an example

limits:
  pull_requests: 5      # per repository, the most urgent first; older ones stay open
  agent_runs: 3         # per repository and run
  # monthly_usd: 50     # for all that the agent does in a month; see docs/agent.md
  parallel: 4           # repositories at once
  test_timeout: 15m     # per command

# Who runs AI models, besides Anthropic and LLM Gateway, which are built in.
providers:
  - name: openai
    url: https://api.openai.com/v1
    key: OPENAI_API_KEY # the name of the variable; leave it out if none is needed
    prices:             # dollars for a million tokens
      - {model: gpt-6.3-astra, input: 8, output: 40}

agent:
  enabled: false
  model: claude-sonnet-5-6 # or llmgateway/glm-5.4; see "The AI agent"
  backup: []            # models that take over, in this order, when a provider fails
  attempts: 2           # per update
  max_budget_usd: 2     # per attempt
  timeout: 15m
  review_rounds: 3      # how often it answers reviews of one pull request; 0: never

triage:                 # does a vulnerability affect the project?
  mode: "off"           # or watch, suggest, lead
  model: claude-sonnet-5-6
  backup: []            # as for the agent
  backup_when_not_sure: false # let them also try when an answer stays open; costs more
  max_budget_usd: 2     # per run, for all repositories together
  max_question_usd: 1   # per question, with every attempt; at least 0.30
  timeout: 10m          # per question
  second_look: false    # let a second agent try to prove each answer wrong, and each "harmless" about your own code; see docs/how-it-works.md
  second_look_model: "" # another model for that; empty: the one that answers

plan:                   # a lead agent decides what a run does first; see "The plan of a run"
  enabled: false        # needs triage
  model: ""             # empty: the triage model
  max_budget_usd: 0.5   # for all plans of a run, as a part of triage.max_budget_usd
  timeout: 5m           # per plan

ask_first:              # which jobs of agents wait for your yes; see "Jobs that wait for a yes"
  jobs: []              # question, code, access, repair, workaround, repair-code, review, plan
  above_usd: 0          # also every job that may cost more; 0: no cost needs a yes
  wait: 10m             # for an answer in the terminal

access_checks:          # agents look for missing access checks; see "Access checks"
  enabled: false
  max_budget_usd: 5     # per run, for all repositories together; not a part of the limit for triage

graph: true             # let one agent alone ask Graphify for a map of the code, if it is installed
guides: true            # let the agents open short security guides; see docs/agent.md

team:                   # several agents for one question or change; see "A team of agents"
  enabled: false
  helpers: 0            # the most agents that the first one can create for a job; 0: as many as it needs
  depth: 0              # the most levels of them; 1: only the first agent creates others; 0: no limit
  parallel: 3           # requests to the model at the same time
  memory: true          # keep facts about a project for later runs
  graph: true           # ask Graphify what calls what, if it is installed
  helpers_model: ""     # another model for every agent but the first; empty: the same one

eval:                   # only for repositories that have `answers`
  max_budget_usd:       # dollars that one run may spend
    weekly: 20          # the run every week
    monthly: 20         # the larger run every month
    change: 20          # the run for a pull request that changes the agent
  models: []            # empty: what triage uses; or names, and "mix" for all its models together
  arms: []              # empty: the usual ones; see "The eval"
  plan: false           # also compare the plan of a run with the usual order

tracker:
  repository: ""        # for example acme/security; empty turns tracking off
  allow_public: false   # public issues would show which projects are vulnerable
  new_issues: 20        # per run, most urgent first
  deadlines:            # in days; 0 means none
    exploited: 3        # attackers already use it
    critical: 7
    high: 30

scanners:               # other tools for `mendwire run`; they need Docker
  trivy: false          # a second opinion about vulnerable packages
  trivy_config: false   # unsafe settings of servers, containers and clouds
  gitleaks: false       # passwords and keys in the files
  gitleaks_history: false # the same in older commits, needs gitleaks
  opengrep: false       # mistakes in the project's own code
  fix_code: false       # draft pull requests for those that the agent calls real
  zizmor: false         # unsafe GitHub Actions workflows
  fix_workflows: false  # draft pull requests for some of what zizmor finds
```

### What counts

A finding fails a check when its severity is at or above `fail_on`, when nobody has rated it yet, when CISA says that attackers use it, or when Zero Wire calls it urgent. With `ignore_unfixed`, one that has no fix never fails it.

In a run, only such findings get an update or an issue. The [agent's answers](#triage) can add some that affect the project. The summary counts all others.

### Only what a change adds

`--baseline` names a folder with an older version of the project, and leaves out what that version has too. In [GitHub Actions](./action.md), `only-new: "true"` does this for pull requests and merge queues. Something that only a Trivy report knows counts as new, unless both versions have the same package in the same version. Packages that Mendwire does not read itself, such as those of Maven, always count as new.

With [`--also`](./check.md#look-for-secrets-and-unsafe-settings), it compares the problems in the project's own files too:

- A secret is known when the older version has the same text anywhere, so you can move it. Another secret in the same place is new.
- A mistake in the code or an unsafe setting is known when the older version has the same problem in the same file. One more of them is new, and so are all in a file with a new name.

```bash
git worktree add ../before main
```

```bash
mendwire check --baseline ../before
```

## Triage

| `triage.mode` | The agent's answers |
| --- | --- |
| `off` | There are none. |
| `watch` | They are only in the summary of the run. |
| `suggest` | They are also in the tracking issues, and in pull requests of private repositories. |
| `lead` | They also decide what is fixed first. With `agent.enabled`, `mode: pull-request` and `test`, the agent may prepare a [workaround](./how-it-works.md#workarounds). |

With [`opengrep`](#other-tools), the agent also says which [mistakes in your own code](./what-it-checks.md#let-an-agent-look-at-them) are real. With `watch`, these answers are only in the summary of the run, and with `suggest` and `lead` also in the issue about them. They decide nothing, also with `lead`.

An answer never hides a vulnerability: one that is "not affected" still gets its update, only later. To accept it, add it to `ignore`. The tracking issue has the text to copy.

The label `triage` on an issue works in every mode, also `off`, as soon as the key of a model is there. Each use has its own limit of `max_budget_usd`.

A question is about one package with all its vulnerabilities, or about one file of your own code. `max_question_usd` is the most that it may cost, and it never gets more than what is left of `max_budget_usd`. With a higher limit, a hard question gets further, but a run may answer fewer of them.

`mendwire triage DIR` also reads the `mendwire.yml` in that folder, which may belong to somebody else. So that file can lower the cost limits, but not raise them above $2 for a run and $1 for a question. A file that you name with `--config` can, and `--max-cost` for the run.

## The plan of a run

With `plan.enabled`, a lead agent decides in which order a run does its work, and which job gets which part of the money. It needs `triage.mode`, and is newer than version 0.3.0. [The plan of a run](./plan.md) explains what it can decide, and what no plan can change.

## Jobs that wait for a yes

With `ask_first`, a person decides whether an agent may begin a job. Without a yes, the run leaves the job out, and its summary says so. This is newer than version 0.3.0. [Steer the agents](./steer.md#say-yes-before-a-job-begins) explains the kinds of jobs, and how to say yes in the terminal and on GitHub.

## Access checks

<Note>

This is newer than version 0.3.0. Until the next release, [build Mendwire yourself](./install.md#build-the-newest-version) to use it.

</Note>

With `access_checks`, agents look for [missing access checks](./what-it-checks.md#missing-access-checks) in every `mendwire run`, such as a page that shows strangers the orders of others. It is off until you turn it on:

```yaml
triage:
  mode: suggest        # watch: only in the summary; suggest or lead: also in an issue
access_checks:
  enabled: true
  max_budget_usd: 5
```

- **It has a limit of its own,** so it takes no money from the questions about vulnerabilities. One question may cost as much as `triage.max_question_usd`. When half of the money is spent, the list of places waits for the next run, and the rest is for looking at those that are on it.
- **A lead can share it out.** With [`plan.enabled`](#the-plan-of-a-run), a lead agent decides which repository comes first, and how much of the money each one gets.
- **It uses the model of `triage`.** So `triage.mode` cannot be `off`.
- **It never writes a public issue.** Mendwire refuses the configuration when `tracker.allow_public` is on, because such an issue would show strangers how to get in.
- **The first run asks the most.** When the money is used up, the result names what is left, and the next run goes on there.
- `exclude_paths` and `ignore` count here too. An entry in `ignore` with the ID `access/missing-check` and a `path` leaves out all places in this file.

Only your central `mendwire.yml` can turn this on. Nobody has tried it with a real model yet, so start with one repository and a low limit.

## Notes about a project

Write down what the code does not say, and name the file in `notes`:

```markdown
- The admin pages are only reachable inside our VPN.
- Users can upload images, but no other files.
```

It can have up to 4,000 bytes. Keep it next to `mendwire.yml`, not in the project, where a stranger could propose a change to it, and leave out passwords. The agent still has to show proof in the code.

To use the notes on your computer, name the file and the repository:

```bash
mendwire triage path/to/web --config mendwire.yml --repository acme/web
```

In a private repository, the agent also gets the notes when it repairs an update or writes a workaround. In a public one it does not: everybody can read the pull request, and the agent could repeat them there. When GitHub does not say which one it is, for example because the token may not read it, the repository counts as public.

## The organization and the regions

Some facts are about all projects, and some only about one place where they run. A region is any such place: a country, a data center, a cluster.

```yaml
organization:
  notes: notes/organization.md
regions:
  - name: north
    notes: notes/north.md
    deployments: notes/north.json
  - name: south
    notes: notes/south.md
repositories:
  - name: acme/web
    notes: notes/web.md
    regions: [north, south]
```

- **`organization.notes`** is for facts such as "every service is behind our login". The agent gets it wherever it gets [the notes about a project](#notes-about-a-project).
- **`regions`** needs a `name` of letters, digits, `-` and `_`, and `notes`, `deployments` or both. A repository lists the regions it runs in.
- **Each text** can have up to 8,000 bytes. All files are next to `mendwire.yml` or below it, as the notes are.
- **`deployments`** says what runs in the region. Write it by hand, or let a tool of yours make it:

```json
{
  "made": "2026-12-24",
  "services": [
    {
      "id": "web-public",
      "repository": "acme/web",
      "path": "site/",
      "environment": "production",
      "public": true,
      "proof": "apps/web/ingress.yaml:12 host: app.example.com"
    }
  ]
}
```

| Field | What it holds |
| --- | --- |
| `made` | the day on which the list was made. The summary of a run shows it, because an old list still counts |
| `id` | a name that no other entry of the file has, of up to 100 characters. Upper and lower case make no difference |
| `repository`, `environment` | what runs, and where, such as `production` or `staging` |
| `path` | the folder of the project that runs there, if it is not all of it |
| `public` | whether anybody can reach it. Leave it out when nobody knows: that is not the same as `false` |
| `proof` | where somebody saw that |

`made`, `id`, `repository` and `environment` are needed, and the others are not. A mistake stops the run, for example a missing field, an unknown one, or an `id` that is there twice. That is also true for an entry about a repository that is not in `mendwire.yml`, although no agent reads it.

The file can have up to 1 MB. What the agent reads about the regions of one repository can have up to 60,000 bytes together.

With regions, each answer of the [triage](#triage) also says whether an attacker can reach the vulnerable code there. An issue shows it as `north: reachable (web-public)`, and so does `mendwire triage` with `--repository`. Mendwire looks up the reason, which is the `id` of an entry, or one or more whole sentences from the region's text:

- What it does not find there becomes `unknown`.
- An entry shows `reachable` only when it has `"public": true`.
- An entry shows `not reachable` only when every entry about the repository in this region has `"public": false`, whatever its environment is. A public test system can be attacked too.
- No sentence shows `not reachable` when one of these entries has `"public": true`.
- A part of a sentence does not count, because it can say the opposite of the whole. So begin each sentence with a capital letter or on a new line, and do not break it into lines, because a line counts as a whole. It needs at least 20 characters, and an issue shows the first 200.
- It changes no answer, no priority and no update. It closes no issue.

When you change a region's text, or an entry about a repository, the agent looks at the open questions of that repository again, which costs money. A new `proof` asks nothing again, and neither does a new text about the organization, because it would do that for every repository.

An issue shows the `id` or the sentence. The agent can also repeat any of these texts in the reason for its answer, which the issue shows, and in a private repository also in a pull request. So leave out what the readers of your issues and pull requests may not know. [The memory](./memory.md) compares all that the agents know.

## The eval

The [eval](./eval.md) measures how well the agent answers. It runs for each repository that names an `answers` file, and costs money. Keep that file next to `mendwire.yml`, like the notes. Loading `mendwire.yml` only checks that the file is there, and the eval reads it.

`eval.max_budget_usd` is what a `weekly`, a `monthly` and a `change` run may spend. It is $20 for each one that you leave out. A run stops when it reaches its limit, and what it did not ask is reported as "not asked".

To allow more than $20, name the file: `mendwire eval --config mendwire.yml`. Without `--config`, Mendwire also reads the `mendwire.yml` in the current folder, but that file can only lower the limit, because somebody else may have written it. `--max-cost` sets the limit of one run, whatever the file says. The projects that the eval clones have no say in it.

In version 0.3.0 and before, all three limits are needed, and there is no `--max-cost`.

`models` lists what to measure. `mix` stands for all models that triage uses, each in its own [job](./agent.md#a-model-for-each-job). Without the list, the eval measures what triage uses: `triage.model`, or the mix when you named others. Each model must have its provider in front when `no-code` or a team arm runs, like `llmgateway/glm-5.4`: a model from Anthropic runs in Claude Code, which works alone and can always read the files. `arms` lists the [arms](./eval.md#the-arms) that are compared, by the names in that table. Without it, [only some of them run](./eval.md#the-arms), because the others cost more or need more in the answer file. Name each one once. A `change` run only uses `single` and `team`.

`plan` also [compares the plan of a lead with the usual order](./eval.md#compare-the-plan-with-the-usual-order). It needs the arm `single`, and does nothing in a `change` run.

Of the [other tools](#other-tools), the eval only uses `scanners.gitleaks`, to keep files with secrets closed as a run does. Your `ignore` entries for Gitleaks count here too.

`mendwire eval report` posts to `tracker.repository`, so set it. A public tracker is refused unless `tracker.allow_public` is set, because the report names your private repositories.

## Owners and deadlines

The `owner` of a project gets its new issues, and needs access to `tracker.repository`. Until then, each run tries again. If a person changes the assignment later, it stays that way.

The deadline counts from the day Mendwire first saw the vulnerability, or from the day its priority went up. If the priority goes down, there is more time, counted from the first day.

An issue that a person closes opens again only for something new: another project or file is affected, attackers begin to use the vulnerability, or there is one more secret, mistake or unsafe setting. To accept something, add it to `ignore`.

## Other tools

`scanners` starts these tools in every `mendwire run`:

| Option | Tool | Finds | Its results |
| --- | --- | --- | --- |
| `trivy` | [Trivy](https://trivy.dev) | vulnerable packages | join the findings of the other sources |
| `trivy_config` | Trivy | [unsafe settings of servers, containers and clouds](./what-it-checks.md#files-for-servers-and-clouds) | one issue for each project |
| `gitleaks` | [Gitleaks](https://gitleaks.io) | passwords and keys in the current files | one issue for each project, and [a change of the code](#revoked-secrets) for those that you revoked |
| `gitleaks_history` | Gitleaks | [passwords and keys that are only in older commits](./what-it-checks.md#secrets-in-older-commits) | one more issue for each project |
| `opengrep` | [Opengrep](https://www.opengrep.dev) | [mistakes in the project's own code](./what-it-checks.md#mistakes-in-your-own-code) | one issue for each project |
| `zizmor` | [zizmor](https://docs.zizmor.sh) | unsafe settings in GitHub Actions workflows | one issue for each project, and [repairs](#repairs-of-workflows) if you want them |

Most of these tools also follow some settings that a project has for them: `.gitleaks.toml`, `.gitleaksignore` and `gitleaks:allow`, `.github/zizmor.yml` and `# zizmor: ignore`, and `#trivy:ignore` in a file. Mendwire does not show what they leave out, and its agent may read a file whose secret they allow. Opengrep follows no settings of a project.

If a tool cannot run, the run fails and says so. [How it works](./how-it-works.md#other-tools) says how secrets stay secret.

### Repairs of your own code

<Note>

This is newer than version 0.3.0. Until the next release, [build Mendwire yourself](./install.md#build-the-newest-version) to use it.

</Note>

With `fix_code: true`, the agent repairs a mistake that Opengrep found in your code, when an agent said before that [the mistake is real](./what-it-checks.md#let-an-agent-look-at-them). It is off until you turn it on, and needs all of this:

```yaml
mode: pull-request
scanners:
  opengrep: true   # finds the mistakes
  fix_code: true
triage:
  mode: suggest    # or lead; an agent says which ones are real
agent:
  enabled: true    # writes the repair
repositories:
  - name: acme/web
    install: [npm ci]
    test: [npm test]
```

The agent works in two steps:

1. **It writes a test** that fails because of the mistake. It may only add new files with the name of a test.
2. **It changes the code** until this test passes. It may not touch the test any more.

Mendwire keeps the work only if

- the new test fails without the change, and passes with it
- all other tests pass before and after it
- Opengrep no longer finds the mistake, and no new one
- the change touches no old test, no list of packages, no [protected file](./safety.md#files-that-it-never-changes), and no file that Opengrep does not look at.

You then get one draft pull request for each rule and file. It shows why the mistake is real, what the agent changed, and what the new test said before. **Read it with care:** a test can fail for another reason than the mistake, and there can be another way to the same weak spot. Free private repositories have no drafts, so there it is a normal pull request.

- **A public repository gets no pull request,** because that would show attackers a weak spot that is still open. The change goes into the private issue instead.
- **If you close the pull request,** Mendwire does not propose the same repair again. When you push to its branch, Mendwire leaves it to you.
- **Each step costs one of the `agent_runs`,** so a repair needs at least two. Updates and workarounds come first, and what is left waits for a later run. A repair that did not work rests for 7 days.
- **Some mistakes stay with you,** and the summary of the run says why: when there is no `test` command, when your tests already fail, or when the project is too large for Opengrep to follow the input from file to file.

Only problems that [count](#what-counts) get a repair, and only your central `mendwire.yml` can turn this on. We have tested it with a made-up model. How often a real one writes a good repair, and what that costs, is not measured yet.

### Repairs of workflows

With `fix_workflows: true`, Mendwire opens a draft pull request that repairs some of what zizmor finds. It is off until you turn it on, and needs `zizmor: true` and `mode: pull-request`:

```yaml
mode: pull-request
scanners:
  zizmor: true
  fix_workflows: true
```

| zizmor finds | Mendwire writes |
| --- | --- |
| `unpinned-uses`: an action has only a tag, such as `v4` | the commit that the tag has now, and the version as a comment |
| `artipacked`: `actions/checkout` leaves its key in the folder | `persist-credentials: false` |
| `excessive-permissions`: a token has every permission, or nothing says what it may do | `permissions` with only `contents: read` |

Fixed rules make these changes, not a model. Mendwire leaves a problem to you, and the summary of the run says why, when

- an action names a branch, such as `main`, because nobody knows which version you want
- a step pushes, publishes or uses the token, or uses an action that Mendwire does not know, and the repair would take the key or a permission away
- other workflows call this one, and the repair would take permissions away
- the file uses anchors, or the line is written in an unusual way.

Only problems that [count](#what-counts) get a repair. All others stay in the issue. There is one pull request for each repository, and it does not count for `limits`. If you close it, Mendwire does not propose the same repairs again.

GitHub wants [one more permission](./setup.md#repairs-of-workflows) for this. [Safety and privacy](./safety.md#the-exception-for-workflows) says what that permission allows. Only your central `mendwire.yml` can turn the option on. One in a project that Mendwire checks does nothing.

### Revoked secrets

A leaked secret works until somebody revokes it, and nobody but you can do that. Taking it out of the code does not help, because Git keeps the old version. So Mendwire changes nothing until you say that the secret is revoked:

1. **Revoke it** where it was made, and create a new one.
2. **Copy the entry** from the issue about leaked secrets into your central `mendwire.yml`. It has the place and the commit. Choose a name for `variable`:

   ```yaml
   revoked:
     - repository: acme/web
       path: src/pay.js
       line: 12
       commit: 3f2a9c51d07be4486a1f0c9d25e7b8a4613cd90e
       variable: STRIPE_KEY # what the code reads instead
   ```

3. **Read the draft pull request** that the next run opens. In it, the code reads the new secret from the environment:

```diff
-const stripe = require("stripe")("the old secret");
+const stripe = require("stripe")(process.env.STRIPE_KEY);
```

This needs `gitleaks: true` and `mode: pull-request`. Fixed rules make the change, not a model.

| Language | The code then reads | When the variable is missing |
| --- | --- | --- |
| JavaScript, TypeScript | `process.env.STRIPE_KEY` | goes on without a value |
| Python | `os.environ["STRIPE_KEY"]` | stops with an error |
| Go | `os.Getenv("STRIPE_KEY")` | goes on with an empty text |
| Java | `System.getenv("STRIPE_KEY")` | goes on without a value |
| Ruby | `ENV.fetch("STRIPE_KEY")` | stops with an error |

**Before you merge it,** give the variable its value everywhere the code runs. The variable stands for everything between the quotes. If that was an address with a password in it, the value is the whole address. Mendwire does not run the changed code. A browser has no such variables, so code for a browser needs another way, such as your own server.

**In a public repository** there is no pull request, because it would show attackers where to look. The issue then lists what to write in which line.

Mendwire leaves a secret to you, and the issue says why, when

- the file is in another language, or in another format such as `.env`, YAML or JSON
- it is not in a simple text between quotes, but for example in a comment or in a text over several lines
- the language wants a fixed value there, such as in `const` in Go or in an annotation in Java
- the same text is in the file once more, in a place that Mendwire cannot change
- the name that reads the environment can mean something else in the file, such as a parameter with the name `os` or `process`
- the file is [protected](./safety.md#files-that-it-never-changes).

An entry is only about the secret that is in this line of this commit. If somebody puts a new one there, Mendwire asks you to revoke that one too. You can delete an entry when its pull request is merged. The old secret stays in the history, so [`gitleaks_history`](./what-it-checks.md#secrets-in-older-commits) still names it until you accept it.

There is one pull request for each repository, and it does not count for `limits`. If you close it, Mendwire does not propose the same change again, but it does so for another secret. An entry in the `mendwire.yml` of a project that Mendwire checks does nothing.

## Environment variables

| Variable | Used by | For |
| --- | --- | --- |
| `GITHUB_TOKEN` or `GH_TOKEN` | `check`, `fix`, `triage`, `run` | a higher rate limit; needs no permissions |
| the same | `publish`, `digest`, `triage --issue` | the issues in `tracker.repository` |
| `MENDWIRE_WRITE_TOKEN` | `publish` | pull requests; `run` and `memory` refuse to start when it is set |
| the same | `publish`, `digest`, `triage --issue` | the issues, on a computer or in a workflow of another repository than `tracker.repository`; then it also has to be allowed to write issues there |
| `MENDWIRE_READ_TOKEN` | `run`, `triage --issue` | cloning private repositories, and reading pull requests and their CI |
| `ANTHROPIC_API_KEY` | `run`, `triage`, `models test` | models from Anthropic |
| `LLM_GATEWAY_API_KEY` | `run`, `triage`, `models test` | models whose name starts with `llmgateway/` |
| your own, from `providers` | `run`, `triage`, `models`, `models test` | the models of that provider |
| `MENDWIRE_TEAM_MEMORY` | `run`, `triage` | the folder where [a team](./team.md#what-it-remembers) keeps its facts, instead of the user's cache folder |
| `MENDWIRE_MEMORY_READ_URL` | `memory pull` | the address of [the database](./memory-database.md) with those facts, for a user who can only read; `run`, `fix`, `triage` and `eval` refuse to start when it is set |
| `MENDWIRE_MEMORY_WRITE_URL` | `memory push` | the same, for a user who can write |
| `MENDWIRE_MEMORY_CA` | `memory pull`, `memory push` | a file with the certificate of the database's own authority, if it has one |
| `MENDWIRE_JOURNAL` | all commands that do work, except `memory` | the folder of [the journal](./dashboard.md#the-journal), or `off`; in a workflow, it [only works in a private repository](./dashboard.md#runs-on-github) |
| `MENDWIRE_TRACES` | `run`, `triage` | the repositories whose [steps](./traces.md) are sent to a service; without it, nothing is |
| `OTEL_EXPORTER_OTLP_ENDPOINT`, `OTEL_EXPORTER_OTLP_HEADERS` | the same | the address of that service, and the headers with its key |
| `MENDWIRE_DASHBOARD` | `dashboard` | the folder with the built page of [the dashboard](./dashboard.md#open-it) |

[Setup](./setup.md) explains how to create the tokens.
