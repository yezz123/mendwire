# Configuration

Mendwire reads `mendwire.yml`. A project can have its own file for `mendwire check` and `mendwire fix`; the central repository has one with `repositories` for `mendwire run`. Every option is optional except `version`. Unknown options are errors, so typing mistakes do not go unnoticed:

```bash
mendwire config validate
```

This example shows the defaults, except for the lists, which are empty by default:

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
    ecosystem: npm      # as OSV writes it: npm, PyPI, Go, crates.io, RubyGems, Packagist
    packages: ["@acme/sdk", "@acme/sdk-*"]

# Names that are never sent to an outside service. They are not checked.
private_packages: ["@acme/internal-*"]

exclude_paths: ["examples/**"]

# uv dependency groups that you deploy. All others count as development, like
# devDependencies in npm, pnpm, Bun and Yarn.
production_groups: [worker]

ignore:
  - id: CVE-2026-12345
    package: lodash     # optional
    repository: acme/web # optional; without it, the entry counts everywhere
    reason: We never call the affected function.
    until: 2027-03-31   # optional; the finding comes back after this day
  - id: zizmor/artipacked # a rule of Gitleaks or zizmor
    path: .github/workflows/docs.yml # optional, only for such rules
    reason: This workflow has no secrets.

repositories:
  - name: acme/web
    branch: main        # default: the repository's default branch
    test: [npm ci, npm test]
    owner: sam          # GitHub user who gets the new issues
    notes: notes/web.md # facts for the agent; see "Notes about a project"
    exclude_paths: []
    production_groups: []

limits:
  pull_requests: 5      # open or new, per repository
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

A finding counts against a check when its severity is at or above `fail_on`, when nobody has rated it yet, or when attackers are known to use it: CISA or Zero Wire lists it.

### Only what a change adds

A project with old vulnerabilities would fail every check. `--baseline` names a folder with an older version of it, and leaves out what that version has too:

```bash
git worktree add ../before main
```

```bash
mendwire check --baseline ../before
```

Both versions are checked now, so a vulnerability that was published today is not blamed on the change. One that moves to another file or version of the same package is not new either. In GitHub Actions, `only-new: "true"` does all of this for pull requests.

## Triage

| `triage.mode` | The agent's answers |
| --- | --- |
| `off` | There are none. |
| `watch` | They are only in the summary of the run. |
| `suggest` | They are also in the tracking issues, and in pull requests of private repositories. |
| `lead` | They also decide what is fixed first. When no update can be installed, the agent may prepare a [temporary workaround](how-it-works.md#workarounds); that also needs `agent.enabled`, `mode: pull-request` and `test`. |

An answer never hides a vulnerability. Even with `lead`, one that is "not affected" still gets its update, only later. To accept it, add it to `ignore` in a pull request. The tracking issue has the text to copy.

## Notes about a project

The agent only sees the code. Write down what the code does not say, for example who can reach the service:

```markdown
- The admin pages are only reachable inside our VPN.
- Users can upload images, but no other files.
```

Save this next to `mendwire.yml` and name the file in `notes`. It can have up to 4,000 bytes. Keep it out of the project itself, where a stranger could propose a change to it, and leave out passwords. When you change the file, the agent answers again. Notes do not prove anything alone: the agent still has to show proof in the code.

The agent also sees the reasons in `ignore` for other vulnerabilities of the same package.

## Owners and deadlines

A new issue is assigned to the `owner` of each project in it. The owner needs access to `tracker.repository`; otherwise the issue stays without one. If a person changes the assignment, it stays that way.

The deadline counts from the day Mendwire first saw the vulnerability in the project. If the priority goes up later, it counts from that day, but the date never moves back. Late issues come first in the weekly summary.

## Other tools

With `scanners`, each timed run also starts these tools, each in its own container:

| Tool | Finds | Its results |
| --- | --- | --- |
| [Trivy](https://trivy.dev) | vulnerable packages | join the findings of the other sources |
| [Gitleaks](https://gitleaks.io) | passwords and keys in the current files, not in old commits | one issue for each project |
| [zizmor](https://docs.zizmor.sh) | unsafe settings in GitHub Actions workflows | one issue for each project |

Issues open from the rating in `fail_on`. If a tool cannot run, the run fails and says so, and no issue is closed because of it. `ignore` accepts a single rule, and `path` limits that to some files. [How it works](how-it-works.md#other-tools) says how secrets stay secret.

## Environment variables

| Variable | Used by | For |
| --- | --- | --- |
| `GITHUB_TOKEN` or `GH_TOKEN` | `check`, `fix`, `run` | a higher rate limit for public advisories; needs no permissions |
| the same | `publish`, `digest` | the issues in `tracker.repository`; needs **Issues** write |
| the same | `triage --issue` | reading the issue; needs **Issues** read |
| `MENDWIRE_READ_TOKEN` | `run`, `triage --issue` | cloning private repositories, and reading pull requests and what CI says about them |
| `MENDWIRE_WRITE_TOKEN` | `publish` | pull requests, and issues when `tracker.repository` is not the repository of the workflow; `run` refuses to start when it is set |
| `ANTHROPIC_API_KEY` | `run`, `triage` | models from Anthropic; on your own computer, the login of the `claude` command also works |
| `LLM_GATEWAY_API_KEY` | `run`, `triage` | models whose name starts with `llmgateway/` |
| your own, from `providers` | `run`, `triage` | the models of that provider |

`mendwire models test` needs the key of the model it tests. [Models and instructions](agent.md) explains how to choose one.
