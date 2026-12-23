# Triage agent: tasks for Yasser and Ali

The plan is on the board: open [board.excalidraw](board.excalidraw) at excalidraw.com, or look at [board.png](board.png).

All numbers are from 23 December 2026. They change when new vulnerabilities are published, so save your own reports as test data.

## Where we are

Everything that needs code is built: Y1 to Y9 and A1 to A5. What is left needs a person. Triage is in `watch` mode: the agent answers, and only the summary of each run shows it. Pull requests are still off, because no token is set.

| Step | State |
| --- | --- |
| Find | works: packages, runtimes, images, whether attackers use a vulnerability, Trivy as a second opinion, leaked secrets and unsafe workflows |
| Triage | works, with [any model](../agent.md) and with notes from the team. Missing: a test set with real answers |
| Update | works: tested pull requests, repairs, workarounds, and a reaction when the project's own CI fails. Not tried on a real pull request yet |
| Manage | works: issues with an owner and a deadline, weekly summary with costs, `ignore` |

## What is left

In this order.

| | What | Who |
| --- | --- | --- |
| 1 | [Go public](../releasing.md#go-public-once): rename this repository, publish the code, then make release 0.2.0 | Yasser |
| 2 | [Y1](#y1-go-live): create the tokens, set `mode: pull-request` | Yasser |
| 3 | [Y4](#y4-connect-it): read the answers in the summaries, then set `triage.mode` to `suggest` | Yasser |
| 4 | Review the parts of A1, A2 and A5 that Yasser added: `internal/scanner`, `internal/inventory/scope.go` | Ali |
| 5 | Agree on question 1 below | both |
| 6 | [A4](#a4-test-set): 20 real findings with the right answers, then compare models | Ali |
| 7 | [Y6](#y6-any-model): one test through the real LLM Gateway, if we want to use it | Yasser |

## Decide together

1. **Who may confirm the answer "not affected"?** Our proposal, and how it is built: whoever approves the pull request that adds the `ignore` entry. Git then keeps who, when and why.
2. **How fast do we fix critical and high findings?** Yasser chose 3 days if attackers already use it, 7 days for critical and 30 days for high. The numbers are in `mendwire.yml`.
3. **Which model, and how much may it cost each month?** We start with `claude-sonnet-5-6`. Triage with it cost 4 to 5 cents for each vulnerability in authx, so we expect about $3 a month. In a small test, `claude-haiku-5-5` cost less than a tenth of that. The test set from A4 tells us whether that is good enough. The limit is $2 in each run, and there are two runs a day.

One question from Ali is answered: a finding that attackers are known to use now fails a check, whatever its rating. A check that could not read the KEV list is incomplete, so it never passes silently.

Only Ali changes `internal/model`, `internal/inventory` and `internal/source`. Only Yasser changes `skills`, `internal/agent`, `internal/llm`, `internal/trial`, `internal/triage`, `internal/pipeline`, `internal/publish` and `internal/tracker`. This way we do not edit the same files. There are exceptions for Ali to review: `internal/source/details.go`, which gives the agent the full text of an advisory, and the parts of A1, A2 and A5 that Yasser added.

## Yasser: the agent

### Y1. Go live

We need no GitHub App. Issues and the weekly summary use the token that GitHub gives every workflow. Only pull requests in other repositories need a personal access token.

- [x] Write issues with GitHub's built-in token.
- [x] Check twice a day, because GitHub can delay or drop a timed run.
- [x] Review and merge Ali's three pull requests and the triage agent.
- [ ] Create the token `MENDWIRE_WRITE_TOKEN`. [docs/setup.md](../setup.md#3-pull-requests) has a link that fills in the form.
- [ ] Create the token `MENDWIRE_READ_TOKEN`, which can only read. authx is public, so only Y7 needs it: without it, the agent cannot read the log when CI fails.
- [ ] Set `mode: pull-request` in `mendwire.yml`.
- [ ] Check that a timed run starts by itself. The first one after the merge is due on 23 December at 14:23 UTC.

**Done when:** one real pull request and one real issue exist, and a timed run started without help.

### Y2. Define the answer

- [x] One format for every answer, in `internal/triage`:

```json
{
  "vulnerability": "CVE-2026-48818",
  "package": "starlette",
  "answer": "not affected",
  "reach": "unknown",
  "reason": "The flaw is in StaticFiles on Windows. authx does not use StaticFiles.",
  "proof": [{ "search": "StaticFiles" }]
}
```

- [x] Three answers: `affected`, `not affected` and `not sure`.
- [x] A proof is a line of code, `{ "file": "app.py", "line": 10, "text": "yaml.load(" }`, or a search that finds nothing. Mendwire looks up both.
- [x] The agent does not choose the priority. [Fixed rules](../how-it-works.md#triage) do.

There is no field `confirmed_by`: a person confirms with an `ignore` entry in a pull request.

**Done when:** an answer without a reason or proof is refused. This works.

### Y3. Build the triage agent

- [x] Give the agent the facts from A2 and A3, the advisory, and earlier answers about the same package.
- [x] Let it only read and search the code: no shell, no network, no tokens, no editing.
- [x] Set a cost limit for each run.
- [x] Treat every text from outside as data. In a test, a comment in the code told the agent to answer "not affected". It answered "affected" and warned about the comment.
- [ ] Pass the test set from A4.

**Done when:** it passes the test set from A4, and never calls an affected case "not affected".

### Y4. Connect it

- [x] Run triage before the fixes, and fix the most urgent finding first.
- [x] Show the answer in the issue, the pull request and the weekly summary. In public repositories, the pull request leaves it out.
- [x] Save each answer. Ask again when the version, the advisory or the code in the proof changes, and after 30 days.
- [x] Start triage when someone adds the label `triage` to an issue, and read the logs in that issue.
- [x] Add the secret `ANTHROPIC_API_KEY`, and set `triage.mode` to `watch`. The secret `LLM_GATEWAY_API_KEY` is there too, for models whose name starts with `llmgateway/`.
- [ ] When the answers are good, set it to `suggest`, and later to `lead`.

**Done when:** the most urgent authx finding gets the first pull request.

### Y5. Workarounds

- [x] If no update exists, or we cannot install it, the agent prepares a small temporary change.
- [x] Keep it only if the tests pass and it touches nothing but code.
- [x] Keep the issue open until the real update is in.
- [x] For public repositories such as authx, put the change into the private issue. A pull request would show attackers the weak spot.

**Done when:** the pull request says "temporary" and the tests pass. This works in a test project with a real vulnerability and the real agent.

### Y6. Any model

- [x] Use a model from any provider: [LLM Gateway](https://llmgateway.io), any other service with OpenAI's chat format, or a local server.
- [x] List the models with prices: `mendwire models`.
- [x] Test a model before we use it: `mendwire models test MODEL`.
- [x] Move the instructions into [skill files](../../skills) that name no model and no vendor.
- [ ] Run the test once through the real LLM Gateway. Until now we tested with a local server that uses the same format. The key is a secret of this repository now, and nobody can read it back, so whoever has the key runs the test on their own computer.

**Done when:** a model through LLM Gateway passes `mendwire models test`.

### Y7. React to the project's own CI

Mendwire runs the test commands from `mendwire.yml`. The project's CI often checks more, and Mendwire [reacts](../how-it-works.md#when-the-projects-ci-fails) when it fails on our pull request.

- [x] Read the result of the checks on every open Mendwire pull request.
- [x] If they fail only with our change, give the end of the log to the agent, as after a failed test, and update the pull request.
- [x] If that does not help, turn it into a draft, and say why in the pull request and the issue.

**Done when:** a pull request with a failing check gets a second commit or a clear comment, without help. This works in tests with a copy of GitHub's API, not on a real pull request yet.

### Y8. Owner and deadline

- [x] Give each repository an owner in `mendwire.yml`, and assign new issues to that person.
- [x] Give each issue a deadline from its priority, with the days from question 2. The issue about leaked secrets or unsafe workflows gets both too.
- [x] List what is late first in the weekly summary.

**Done when:** nobody has to ask who looks after an issue, or until when. New authx issues go to yezz123.

### Y9. Let the agent learn from the team

- [x] Read a short file with facts about each project, for example "only reachable inside our VPN". It belongs next to `mendwire.yml`, not into the project, where a stranger could change it. [How to write one](../configuration.md#notes-about-a-project).
- [x] Show the agent the `ignore` entries that people wrote about the same package, with their reasons.
- [x] Show the cost of the last 30 days in the weekly summary.

**Done when:** a fact that somebody wrote down once changes the next answer, and the proof is still checked. This works. authx has no notes yet.

## Ali: tools and facts

### A1. Trivy

- [x] Turn its JSON report into our findings:

| Trivy | Mendwire |
| --- | --- |
| `VulnerabilityID` | `advisory.id` |
| `PkgName`, `InstalledVersion` | `component.name`, `component.version` |
| `FixedVersion` | `fixed_version` |
| `Target` | `component.path` |

- [x] Merge findings that share the file, the package, the version and any ID. Trivy may use a CVE ID where we use a GHSA ID.
- [x] Run Trivy in a container, with the exact version below, in each timed run.
- [x] If Trivy fails, report the scan as incomplete. Never report "nothing found".

**Done when:** all 44 Trivy findings for authx merge with ours (271 with development packages), and none appears twice. This works: 291 findings, 44 of them also from Trivy.

### A2. Production or development

- [x] Mark each package as production or development. In `uv.lock`, start from the project's `dependencies` and follow them. Trivy's report has the same answer in the field `Dev`, so you can compare.
- [x] Do the same for npm, pnpm and Bun. We locked the same small project with all three: each one gave the same 73 packages for production and 200 for development. `yarn.lock` does not tell, so its packages count as production.
- [x] If we cannot tell, count it as production.
- [x] Decide what to do with uv dependency groups. They count as development, unless `production_groups` in `mendwire.yml` names them.

**Done when:** authx shows 59 findings to check and 232 with low priority.

### A3. Do attackers use it?

- [x] Add the CISA KEV list: vulnerabilities that attackers are known to use.
- [x] Add the EPSS score: the chance of attacks in the next 30 days.
- [x] Raise the priority when a finding is on the KEV list, also for a development tool.

**Done when:** CVE-2026-48710 is marked as used by attackers.

### A4. Test set

- [x] Pick 20 authx findings: some affected, some not, some unclear. 3 are affected, 2 are unclear, and 15 are not affected. authx has only these three that are clearly affected, so only five answers can catch a wrong "not affected".
- [x] Decide the answers yourself, before you look at the agent's. Otherwise the test only repeats its mistakes. Two answers are not independent: CVE-2026-48710 is on the board, and CVE-2026-48818 is the example in Y2.
- [x] Write them into one file, in the format from Y2: `{ "findings": [ ... ] }`. Do not put it into authx, because that repository is public. They are in [authx-answers.json](authx-answers.json), for authx at commit `aea8fdc`. Every proof passes Mendwire's own checks.
- [x] Compare them with the agent. The command fails when an answer is wrong, and counts every wrong "not affected":

```bash
mendwire triage path/to/authx --expect docs/triage/authx-answers.json
```

- [ ] Yasser reviews them.
- [x] Run it with two or three models, for example a large and a small one, and pick the cheapest that makes no dangerous mistake:

```bash
mendwire triage path/to/authx --expect docs/triage/authx-answers.json --model claude-haiku-5-5 --max-cost 1
```

On 23 December 2026:

| Model | Same | Not sure | Different | Wrongly "not affected" | Cost |
| --- | --- | --- | --- | --- | --- |
| `claude-haiku-5-5` | 15 | 4 | 1 | 0 | $0.06 |
| `claude-sonnet-5-6` | 19 | 0 | 1 | 0 | $1.05 |

Both differences are answers we marked "not sure" and a model called "affected": Haiku on CVE-2026-34180 in cryptography, and Sonnet on CVE-2026-155940 in starlette. Sonnet got only the summary of that advisory, because OSV did not have it yet. Haiku is the cheapest that made no dangerous mistake, but it answers "not sure" more often, which leaves more for a person. A question needs at least $0.30 of the limit, so `--max-cost` below that answers nothing.

**Done when:** we both agree on all 20.

### A5. Secrets and workflows

- [x] Add Gitleaks (passwords and keys in the code) and zizmor (unsafe GitHub workflows).
- [x] Give them their own kind of finding, because they have no CVE and no version to update. There is one issue for each project and tool.
- [x] Never print a secret: not in logs, not in issues, and not to the agent. While the agent works, files with a secret are closed. [The limits](../how-it-works.md#other-tools).

**Done when:** authx shows its 32 workflow findings, and a test proves that a secret is never printed. This works.

## Tool examples

In March 2026, attackers published hacked versions of Trivy and moved almost all version tags of `trivy-action` ([advisory](https://github.com/aquasecurity/trivy/security/advisories/GHSA-69fq-xp46-6x23)). So every tool here has a fixed checksum, and can only read the project. The scans run without a network. `mendwire run` starts the first three by itself, with the versions in [one file](../../internal/scanner/Dockerfile). These commands are for trying them by hand.

Run these in the project you want to check. Start with the settings that all of them share:

```bash
RUN="docker run --rm --read-only --cap-drop ALL --security-opt no-new-privileges --tmpfs /tmp"
TRIVY="ghcr.io/aquasecurity/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36"
GITLEAKS="ghcr.io/gitleaks/gitleaks:v8.30.1@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f"
ZIZMOR="ghcr.io/zizmorcore/zizmor:1.33.1@sha256:ecd3ffe6158de1322e05a044ed43749bee12b1dccb7e1a7859bc6ac4b2a1c516"
```

In zsh, run `setopt shwordsplit` first.

**Trivy: get the database.** This is the only Trivy step that needs the network.

```bash
$RUN -v trivy-cache:/cache $TRIVY image --cache-dir /cache --download-db-only
```

**Trivy: check the packages of a project.** Add `--include-dev-deps` to see development packages too.

```bash
$RUN --network none -v trivy-cache:/cache -v "$PWD:/src:ro" $TRIVY fs --cache-dir /cache --skip-db-update --offline-scan --format json /src > trivy.json
```

One finding looks like this (shortened):

```json
{
  "VulnerabilityID": "CVE-2026-63374",
  "PkgName": "anyio",
  "InstalledVersion": "4.8.0",
  "FixedVersion": "4.14.2",
  "Severity": "CRITICAL"
}
```

**Trivy: find mistakes in Dockerfiles and cloud settings.**

```bash
$RUN --network none -v trivy-cache:/cache -v "$PWD:/src:ro" $TRIVY config --cache-dir /cache --skip-check-update /src
```

**Trivy: check a Docker image.**

```bash
docker save node:26-alpine -o image.tar
$RUN --network none -v trivy-cache:/cache -v "$PWD:/src:ro" $TRIVY image --cache-dir /cache --skip-db-update --offline-scan --input /src/image.tar
```

**Trivy: hide what a person confirmed as "not affected".** Save the answer as an [OpenVEX](https://openvex.dev) file and add `--vex /src/answers.openvex.json` to the `fs` command. We tried it with CVE-2026-48818 on authx: 44 findings became 43.

**Gitleaks: find passwords and keys.** `--redact=100` hides the secret itself. Delete `trivy.json` and `image.tar` first, or it checks them too.

```bash
$RUN --network none -v "$PWD:/src:ro" $GITLEAKS dir /src --redact=100
```

**zizmor: check GitHub workflows.** It ends with an error code when it finds something.

```bash
$RUN --network none -v "$PWD:/src:ro" $ZIZMOR --offline /src
```

**CISA KEV: is it used by attackers?** This prints the date it was added, or nothing.

```bash
curl -s https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json | jq -r '.vulnerabilities[] | select(.cveID == "CVE-2026-48710") | .dateAdded'
```

**EPSS: how likely are attacks?** `0.74` means 74%.

```bash
curl -s "https://api.first.org/data/v1/epss?cve=CVE-2026-48710" | jq -r '.data[0].epss'
```

**govulncheck: does our Go code call the vulnerable function?**

```bash
go run golang.org/x/vuln/cmd/govulncheck@v1.11.0 ./...
```

We skip two tools. Grype found exactly the same 41 findings as Trivy in the Node image. OSV-Scanner uses the same database as Mendwire, and found nothing new in authx.
