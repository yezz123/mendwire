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

# Also check every repository with Trivy, in a container. This needs Docker.
# When Trivy fails, the scan is incomplete. See how-it-works.md#trivy.
trivy:
  enabled: false
  # Must end with @sha256: and a digest. A tag alone is refused.
  image: ghcr.io/aquasecurity/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36

# Also look for passwords and keys in the files of every repository, with
# Gitleaks, and for unsafe GitHub workflows, with zizmor. Both run in a
# container and need Docker. See how-it-works.md#secrets-and-workflows.
gitleaks:
  enabled: false
  image: ghcr.io/gitleaks/gitleaks:v8.30.1@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f
zizmor:
  enabled: false
  image: ghcr.io/zizmorcore/zizmor:1.33.1@sha256:ecd3ffe6158de1322e05a044ed43749bee12b1dccb7e1a7859bc6ac4b2a1c516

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
```

`trivy.enabled` counts for the repositories of the central file: in `run` and `triage --issue`. A `mendwire.yml` inside a project does not turn Trivy on for `check`, `fix` or `triage`; use `check --trivy` there. `check --trivy` uses `trivy.image`, but refuses another image from a file that it found inside the checked project; pass that file with `--config` if you trust it. Trivy's database, about 2 GB, is kept in the cache folder of the user: `~/.cache/mendwire/trivy` on Linux, `~/Library/Caches/mendwire/trivy` on macOS.

`gitleaks.enabled` and `zizmor.enabled` count in `run` only, and `check --gitleaks` and `check --zizmor` turn the tools on for one project. Their images must end with a digest too, and `check` refuses another image from a file inside the checked project. They keep nothing in the cache folder.

A finding counts against a check when its severity is at or above `fail_on`, when nobody has rated it yet, or when attackers are known to use it: CISA or Zero Wire lists it. Every secret that Gitleaks finds counts, and a workflow finding of zizmor counts at or above `fail_on`.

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
| `ANTHROPIC_API_KEY` | `run`, `triage` | models from Anthropic; on your own computer, `triage` can also use the login of the `claude` command |
| `LLM_GATEWAY_API_KEY` | `run`, `triage` | models whose name starts with `llmgateway/` |
| your own, from `providers` | `run`, `triage` | the models of that provider |

`mendwire models test` needs the key of the model it tests. [Models and instructions](agent.md) explains how to choose one.
