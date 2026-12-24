# Configuration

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
  - id: zizmor/artipacked # a rule of Gitleaks or zizmor
    path: .github/workflows/docs.yml # optional, only for such rules
    reason: This workflow has no secrets.

repositories:
  - name: acme/web
    branch: main        # default: the repository's default branch
    test: [npm ci, npm test] # what a command leaves running is stopped when it ends
    owner: sam          # GitHub user who gets the new issues
    notes: notes/web.md # facts for the agent; see "Notes about a project"
    answers: ""         # file with true answers for the eval, like answers/web.json; see "The eval"
    exclude_paths: []
    production_groups: []

limits:
  pull_requests: 5      # per repository, the most urgent first; older ones stay open
  agent_runs: 3         # per repository and run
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
  model: claude-sonnet-5-6 # or llmgateway/glm-5.4; see docs/agent.md
  attempts: 2           # per update
  max_budget_usd: 2     # per attempt
  timeout: 15m

triage:                 # does a vulnerability affect the project?
  mode: "off"           # or watch, suggest, lead
  model: claude-sonnet-5-6
  max_budget_usd: 2     # per run, for all repositories together
  timeout: 10m          # per question

graph: true             # let one agent alone ask Graphify for a map of the code, if it is installed

team:                   # several agents for one question or change; see docs/team.md
  enabled: false
  helpers: 6            # at most, for each question or change
  depth: 2              # levels of helpers; 1: no helper has helpers of its own
  parallel: 3           # requests to the model at the same time
  memory: true          # keep facts about a project for later runs
  graph: true           # ask Graphify what calls what, if it is installed

eval:                   # only for repositories that have `answers`
  max_budget_usd:       # dollars; with `answers`, set all three above 0
    weekly: 0           # the run every week
    monthly: 0          # the larger run every month
    change: 0           # the run for a pull request that changes the agent
  models: []            # empty: the triage model; others need provider/model
  arms: []              # empty: all of them; see "The eval"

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
  gitleaks: false       # passwords and keys in the files
  zizmor: false         # unsafe GitHub Actions workflows
```

### What counts

A finding fails a check when its severity is at or above `fail_on`, when nobody has rated it yet, when CISA says that attackers use it, or when Zero Wire calls it urgent. With `ignore_unfixed`, one that has no fix never fails it.

In a run, only such findings get an update or an issue. The [agent's answers](#triage) can add some that affect the project. The summary counts all others.

### Only what a change adds

`--baseline` names a folder with an older version of the project, and leaves out what that version has too. In [GitHub Actions](action.md), `only-new: "true"` does this for pull requests and merge queues. Something that only a Trivy report knows counts as new, unless both versions have the same package in the same version. Packages that Mendwire does not read itself, such as those of Maven, always count as new.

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
| `lead` | They also decide what is fixed first. With `agent.enabled`, `mode: pull-request` and `test`, the agent may prepare a [workaround](how-it-works.md#workarounds). |

An answer never hides a vulnerability: one that is "not affected" still gets its update, only later. To accept it, add it to `ignore`. The tracking issue has the text to copy.

The label `triage` on an issue works in every mode, also `off`, as soon as the key of a model is there. Each use has its own limit of `max_budget_usd`.

`mendwire triage DIR` also reads the `mendwire.yml` in that folder, which may belong to somebody else. So that file can lower the cost limit, but not raise it above $2. `--max-cost` and a file that you name with `--config` can.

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

## The eval

The [eval](eval.md) measures how well the agent answers. It runs for each repository that names an `answers` file, and costs money. Keep that file next to `mendwire.yml`, like the notes. Loading `mendwire.yml` only checks that the file is there, and the eval reads it.

With `answers`, `eval.max_budget_usd` needs a `weekly`, a `monthly` and a `change` limit, each above 0. They have no default. A run stops when it reaches its limit, and what it did not ask is reported as "not asked".

`models` lists what to measure. Without it, the eval measures `triage.model`, which must have its provider in front when `no-code` or a team arm runs, like `llmgateway/glm-5.4`: a model from Anthropic runs in Claude Code, which works alone and can always read the files. `arms` lists the [arms](eval.md#the-arms) that are compared, by the names in that table. Without it, all of them run. Name each one once. A `change` run only uses `single` and `team`.

Of the [other tools](#other-tools), the eval only uses `scanners.gitleaks`, to keep files with secrets closed as a run does. Your `ignore` entries for Gitleaks count here too.

`mendwire eval report` posts to `tracker.repository`, so set it. A public tracker is refused unless `tracker.allow_public` is set, because the report names your private repositories.

## Owners and deadlines

The `owner` of a project gets its new issues, and needs access to `tracker.repository`. Until then, each run tries again. If a person changes the assignment later, it stays that way.

The deadline counts from the day Mendwire first saw the vulnerability, or from the day its priority went up. If the priority goes down, there is more time, counted from the first day.

An issue that a person closes opens again only for something new: another project or file is affected, attackers begin to use the vulnerability, or there is one more secret or unsafe setting. To accept something, add it to `ignore`.

## Other tools

`scanners` starts these tools in every `mendwire run`:

| Tool | Finds | Its results |
| --- | --- | --- |
| [Trivy](https://trivy.dev) | vulnerable packages | join the findings of the other sources |
| [Gitleaks](https://gitleaks.io) | passwords and keys in the current files | one issue for each project |
| [zizmor](https://docs.zizmor.sh) | unsafe settings in GitHub Actions workflows | one issue for each project |

Gitleaks and zizmor also follow the settings that a project has for them: `.gitleaks.toml`, `.gitleaksignore` and `gitleaks:allow`, `.github/zizmor.yml` and `# zizmor: ignore`. Mendwire does not show what they leave out, and its agent may read a file whose secret they allow.

If a tool cannot run, the run fails and says so. [How it works](how-it-works.md#other-tools) says how secrets stay secret.

## Environment variables

| Variable | Used by | For |
| --- | --- | --- |
| `GITHUB_TOKEN` or `GH_TOKEN` | `check`, `fix`, `triage`, `run` | a higher rate limit; needs no permissions |
| the same | `publish`, `digest`, `triage --issue` | the issues in `tracker.repository` |
| `MENDWIRE_WRITE_TOKEN` | `publish` | pull requests; `run` refuses to start when it is set |
| the same | `publish`, `digest`, `triage --issue` | the issues, on a computer or in a workflow of another repository than `tracker.repository`; then it also has to be allowed to write issues there |
| `MENDWIRE_READ_TOKEN` | `run`, `triage --issue` | cloning private repositories, and reading pull requests and their CI |
| `ANTHROPIC_API_KEY` | `run`, `triage`, `models test` | models from Anthropic |
| `LLM_GATEWAY_API_KEY` | `run`, `triage`, `models test` | models whose name starts with `llmgateway/` |
| your own, from `providers` | `run`, `triage`, `models`, `models test` | the models of that provider |
| `MENDWIRE_TEAM_MEMORY` | `run`, `triage` | the folder where [a team](team.md#what-it-remembers) keeps its facts, instead of the user's cache folder |
| `MENDWIRE_JOURNAL` | all commands that do work | the folder of [the journal](dashboard.md#the-journal), or `off` |
| `MENDWIRE_DASHBOARD` | `dashboard` | the folder with the built page of [the dashboard](dashboard.md#open-it) |

[Setup](setup.md) explains how to create the tokens.
