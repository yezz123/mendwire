# Triage agent: tasks for Yasser and Ali

The plan is on the board: open [board.excalidraw](board.excalidraw) at excalidraw.com, or look at [board.png](board.png).

All numbers are from 23 December 2026. They change when new vulnerabilities are published, so save your own reports as test data.

## Where we are

| Task | State |
| --- | --- |
| Y1 Go live | the code is ready; Yasser has to add a token and merge |
| Y2, Y3, Y4, Y5 | built and tested, on the branch `feature/triage-agent`; not used for real yet |
| A1, A2, A3 | built by Ali, waiting for review: [Trivy](https://github.com/yezz123/mendwire/pull/3), [production or development](https://github.com/yezz123/mendwire/pull/1), [attackers](https://github.com/yezz123/mendwire/pull/2) |
| A4 | next; the format is below |
| A5 | open |

## Decide together

1. **Who may confirm the answer "not affected"?** Our proposal, and how it is built: whoever approves the pull request that adds the `ignore` entry. Git then keeps who, when and why.
2. **How fast do we fix critical and high findings?** Open.
3. **How much may the agent cost each month?** Triage cost 4 to 5 cents for each vulnerability in our tests. We expect about $3 a month for authx. The limit is $2 in each run, and there are two runs a day.

One question from Ali is answered: a finding that attackers are known to use now fails a check, whatever its rating.

Only Ali changes `internal/model`, `internal/inventory` and `internal/source`. Only Yasser changes `internal/agent`, `internal/triage`, `internal/pipeline`, `internal/publish` and `internal/tracker`. This way we do not edit the same files. There is one exception to review: `internal/source/details.go` is new and gives the agent the full text of an advisory.

## Yasser: the agent

### Y1. Go live

We need no GitHub App. Issues and the weekly summary use the token that GitHub gives every workflow. Only pull requests in other repositories need a personal access token.

- [x] Write issues with GitHub's built-in token.
- [x] Check twice a day, because GitHub can delay or drop a timed run.
- [ ] Review and merge Ali's three pull requests and this branch.
- [ ] Create the token `MENDWIRE_WRITE_TOKEN`. [docs/setup.md](../setup.md#3-pull-requests) has a link that fills in the form.
- [ ] Set `mode: pull-request` in `mendwire.yml`.
- [ ] Check that a timed run starts by itself. None had started by 12:00 UTC on 23 December.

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
- [ ] Add the secret `ANTHROPIC_API_KEY`, and set `triage.mode` to `watch`, then `suggest`, then `lead`.

**Done when:** the most urgent authx finding gets the first pull request.

### Y5. Workarounds

- [x] If no update exists, or we cannot install it, the agent prepares a small temporary change.
- [x] Keep it only if the tests pass and it touches nothing but code.
- [x] Keep the issue open until the real update is in.
- [x] For public repositories such as authx, put the change into the private issue. A pull request would show attackers the weak spot.

**Done when:** the pull request says "temporary" and the tests pass. This works in a test project with a real vulnerability and the real agent.

## Ali: tools and facts

### A1. Trivy

- [ ] Run Trivy in a container, with the exact version below.
- [ ] Turn its JSON report into our findings:

| Trivy | Mendwire |
| --- | --- |
| `VulnerabilityID` | `advisory.id` |
| `PkgName`, `InstalledVersion` | `component.name`, `component.version` |
| `FixedVersion` | `fixed_version` |
| `Target` | `component.path` |

- [ ] Merge findings that share the file, the package, the version and any ID. Trivy may use a CVE ID where we use a GHSA ID.
- [ ] If Trivy fails, report the scan as incomplete. Never report "nothing found".

**Done when:** all 44 Trivy findings for authx merge with ours (271 with development packages), and none appears twice.

### A2. Production or development

- [ ] Mark each package as production or development. In `uv.lock`, start from the project's `dependencies` and follow them. Trivy's report has the same answer in the field `Dev`, so you can compare.
- [ ] Do the same for npm.
- [ ] If we cannot tell, count it as production.

**Done when:** authx shows 59 findings to check and 232 with low priority.

### A3. Do attackers use it?

- [ ] Add the CISA KEV list: vulnerabilities that attackers are known to use.
- [ ] Add the EPSS score: the chance of attacks in the next 30 days.
- [ ] Raise the priority when a finding is on the KEV list, also for a development tool.

**Done when:** CVE-2026-48710 is marked as used by attackers.

### A4. Test set

- [ ] Pick 20 authx findings: some affected, some not, some unclear.
- [ ] Decide the answers yourself, before you look at the agent's. Otherwise the test only repeats its mistakes.
- [ ] Write them into one file, in the format from Y2: `{ "findings": [ ... ] }`. Do not put it into authx, because that repository is public.
- [ ] Compare them with the agent. The command fails when an answer is wrong, and counts every wrong "not affected":

```bash
mendwire triage path/to/authx --expect answers.json
```

- [ ] Yasser reviews them.

**Done when:** we both agree on all 20.

### A5. Secrets and workflows

- [ ] Add Gitleaks (passwords and keys in the code) and zizmor (unsafe GitHub workflows).
- [ ] Give them their own kind of finding, because they have no CVE and no version to update.
- [ ] Never print a secret: not in logs, not in issues, and not to the agent.

**Needs:** A1. **Done when:** authx shows its 32 workflow findings, and a test proves that a secret is never printed.

## Tool examples

In March 2026, attackers published hacked versions of Trivy and moved almost all version tags of `trivy-action` ([advisory](https://github.com/aquasecurity/trivy/security/advisories/GHSA-69fq-xp46-6x23)). So every tool here has a fixed checksum, and can only read the project. The scans run without a network.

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
