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

ignore:
  - id: CVE-2026-12345
    package: lodash     # optional
    repository: acme/web # optional; without it, the entry counts everywhere
    reason: We never call the affected function.
    until: 2027-03-31   # optional; the finding comes back after this day

repositories:
  - name: acme/web
    branch: main        # default: the repository's default branch
    test: [npm ci, npm test]
    exclude_paths: []

limits:
  pull_requests: 5      # open or new, per repository
  agent_runs: 3         # per repository and run
  parallel: 4           # repositories at once
  test_timeout: 15m     # per command

agent:
  enabled: false
  model: claude-sonnet-5-6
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
```

A finding counts against a check when its severity is at or above `fail_on`, when nobody has rated it yet, or when attackers are known to use it: CISA or Zero Wire lists it.

## Triage

| `triage.mode` | The agent's answers |
| --- | --- |
| `off` | There are none. |
| `watch` | They are only in the summary of the run. |
| `suggest` | They are also in the tracking issues, and in pull requests of private repositories. |
| `lead` | They also decide what is fixed first. When no update can be installed, the agent may prepare a [temporary workaround](how-it-works.md#workarounds); that also needs `agent.enabled`, `mode: pull-request` and `test`. |

An answer never hides a vulnerability. Even with `lead`, one that is "not affected" still gets its update, only later. To accept it, add it to `ignore` in a pull request. The tracking issue has the text to copy.

## Environment variables

| Variable | Used by | For |
| --- | --- | --- |
| `GITHUB_TOKEN` or `GH_TOKEN` | `check`, `fix`, `run` | a higher rate limit for public advisories; needs no permissions |
| the same | `publish`, `digest` | the issues in `tracker.repository`; needs **Issues** write |
| the same | `triage --issue` | reading the issue; needs **Issues** read |
| `MENDWIRE_READ_TOKEN` | `run`, `triage --issue` | cloning private repositories and reading their pull requests |
| `MENDWIRE_WRITE_TOKEN` | `publish` | pull requests, and issues when `tracker.repository` is not the repository of the workflow; `run` refuses to start when it is set |
| `ANTHROPIC_API_KEY` | `run`, `triage` | the agent; on your own computer, `triage` can also use the login of the `claude` command |
