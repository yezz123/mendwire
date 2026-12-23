# How it works

This page follows one run from start to end. [Architecture](architecture.md) explains the two jobs, what is sent where, and the code.

## A run

1. **Inventory.** Mendwire clones each repository and reads its lockfiles, version files, Dockerfiles and Compose files. In the lockfiles of uv, npm, pnpm, Bun and Yarn it also follows the project's dependencies, so each package is marked as running with the project or only in development tools, tests and docs. `yarn.lock` does not say what the project itself needs, so Mendwire reads the `package.json` beside it and the one of each workspace member. If a lockfile does not tell, the package counts as running with the project. That is also the case when a `package.json` is missing, or when a Yarn workspace member could be somewhere Mendwire does not look: in a folder it leaves out, behind a link, or behind a workspace pattern it does not understand, such as `packages/{a,b}`. Then nothing in that lockfile is marked as development. Newer pnpm lockfiles also list what pnpm itself needs; those packages are checked too, and nothing tells how they are used.
2. **Match.** It asks each source about the exact versions, and merges entries that describe the same vulnerability. The highest severity counts, and the highest fixed version. [Trivy](#other-tools) can add a second opinion. `check --trivy-report` reads a report that you made with `--format json`; run Trivy on the same directory, so that the paths agree. Each entry joins the component Mendwire found in the same file, and a vulnerability that both report is one finding. When a feed reports it too, the report only adds Trivy to its sources; its severity, fix and text never replace the feed's. Entries for files Mendwire does not read, such as Java or .NET, are kept as Trivy wrote them. Then it marks the vulnerabilities that CISA lists as used by attackers, and adds the EPSS score, the chance of attacks in the next 30 days. When one of the two cannot be read, the report says so, and the update still goes ahead. A `check` without the CISA list is incomplete and exits with 2, because a vulnerability on that list fails a check whatever its rating. Add `--allow-partial` to let it pass. A missing EPSS score changes no result.
3. **Triage,** if it is on. An agent reads the code to find out whether each vulnerability affects the project. [More below](#triage).
4. **Look for decisions.** An update is left alone when its pull request is open and still good, when someone else pushed to it, or when a person closed it. If the project's own CI fails on an open one, Mendwire [reacts](#when-the-projects-ci-fails).
5. **Update.** The project's own package manager moves the vulnerable package to a fixed version, and the pull request names the version it chose. A new scan has to confirm that the vulnerability is gone.
6. **Test.** The project's tests run before and after, so a pull request can tell a broken update from tests that were broken already.
7. **Ask the agent,** if it is on, and only when an update breaks the tests or cannot be made. If there is still no update, it may prepare a [workaround](#workarounds).
8. **Publish.** Another job turns the results into pull requests and issues. If the tests fail only with the update, the pull request is a draft.

## Triage

The official rating says how bad a vulnerability can be, not whether it matters to your project. Triage answers that second question.

1. Vulnerabilities in tools that only development uses are left out, unless attackers use them. They have low priority, get no new issue, and still get updates.
2. For the rest, the agent gets the advisory and what is known about attacks. The advisory's full text comes from OSV.dev, or from the repository that published it when OSV.dev does not have it yet. It reads the project's code and answers `affected`, `not affected` or `not sure`, with a reason and a proof.
3. Mendwire looks up each proof. A proof is a line of code, which has to be there, or a search that finds nothing. An entry in a lockfile or manifest is not enough, because it only shows that the package is installed. An answer without a good proof becomes `not sure`.
4. Fixed rules turn the answer into a priority:

| Priority | When |
| --- | --- |
| critical | attackers already use it |
| high | it affects the project and an attacker can easily reach it; or attackers use it, but only development tools have it or the agent says "not affected" |
| medium | it affects the project, but is hard to reach |
| low | only development tools have it, or the agent says "not affected" |
| the official rating | the agent is not sure, does not know how easy it is to reach, or gave no answer |

The official rating moves this a little. A critical one stays critical when it is easy to reach, and becomes high when it is hard to reach. A low one that affects the project is medium when it is easy to reach, and otherwise stays low.

Mendwire keeps an answer for 30 days, or 7 days for `not sure`. It asks again earlier when the version, the advisory or the code in the proof changes. So the first run costs the most: 4 to 5 cents for each vulnerability in our tests. When `max_budget_usd` is used up, the rest waits for the next run.

**A person decides.** An answer never closes an issue. To confirm "not affected", add the entry from the issue to `ignore` in a pull request. Whoever approves that pull request has confirmed it, and Git keeps the record. The entry ends after six months, and then the question comes back.

**Ask again.** Write what you know in the issue, for example a log, and add the label `triage`. The agent reads it, looks at the code again and answers in a comment. This works in any issue of the tracking repository that names a vulnerability or a package. Mendwire hides common kinds of keys before the agent sees the text, but do not rely on that: leave secrets out of issues.

## When the project's CI fails

A project's CI often checks more than the commands in `test`. In each run, Mendwire reads the result of GitHub Actions on its open pull requests:

1. Jobs that also fail without the update are not its problem, so it leaves them out.
2. For the others, the agent gets the end of the log and changes the update. The result has to pass the commands in `test`, and then goes into the same pull request.
3. If that does not help after `agent.attempts`, or the agent is off, the pull request becomes a draft, if GitHub allows drafts there. A comment and the tracking issue say which checks fail.

Mendwire leaves a pull request alone after a person has pushed to it.

## Other tools

Trivy, [Gitleaks](https://gitleaks.io) and [zizmor](https://docs.zizmor.sh) run in containers right after the clone, before any code of the project runs. In March 2026, attackers published a malicious Trivy release and moved the tags of its GitHub Action. So Mendwire names each image by its checksum in [one file](../internal/scanner/Dockerfile), which Dependabot updates in a pull request. The containers get no network, no token and no way to change the project. Only one step has network: it downloads Trivy's list of vulnerabilities, before any project is there.

If Trivy fails, the scan counts as incomplete: no update is made and no issue is closed.

**Secrets stay secret.** Gitleaks hides them in its report, and Mendwire reads only the rule, the file and the line. The agent does not see a file with a secret either: while it works, a short notice takes the place of the file. If Gitleaks is on but fails, the agent does not start. This has two limits. Gitleaks can miss a secret. And when a test fails, its output goes to the agent and into the pull request; there Mendwire hides only common kinds of keys.

## Workarounds

When a vulnerability affects the project and no update can be installed, the agent may write a small temporary change that keeps the weak part from being reached. Mendwire keeps the change only if:

- the project's tests pass without it and with it,
- it touches no lockfile, manifest, workflow, Git setting or agent instruction,
- a comment in the code names the vulnerability, so that somebody can remove it later.

It becomes a draft pull request with "Temporary workaround" in the title, and the issue stays open until the real update. In a public repository, such a pull request would show attackers the weak spot. There, Mendwire opens none and puts the change into the private tracking issue instead. The tests cannot prove that a workaround stops an attack, so review it with care.

## Limits

- If you run Trivy yourself for `check --trivy-report`, name it by an exact version or checksum, and run it without tokens.
- Gitleaks looks at the current files. A secret that was deleted is still in Git's history, and still has to be revoked.
- Mendwire reads only GitHub Actions, not the results of other CI services.
- Only exact versions are checked. Dependencies without a lockfile, and tags such as `node:26`, are reported as not checked.
- Some briefings and advisories name no versions that a program can compare. They are listed as notes to check by hand.
- Base images outside the list in the [README](../README.md#what-it-understands) are not matched by their tag. Checking the built image with `--rootfs` covers the packages in them.
- A finding means that a vulnerable version is present, not that your project can be attacked through it. Triage helps to tell the difference, but the agent can be wrong, and it does not see the code of the packages themselves.
