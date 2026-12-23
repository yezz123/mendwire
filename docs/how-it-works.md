# How it works

## A run

1. **Inventory.** Mendwire clones each repository and reads its lockfiles, version files, Dockerfiles and Compose files. In `uv.lock` it also follows the project's dependencies, so each package is marked as running with the project or only in development tools, tests and docs.
2. **Match.** It asks each source about the exact versions, and merges entries that describe the same vulnerability. The highest severity counts, and the highest fixed version. With `trivy.enabled`, [Trivy](https://trivy.dev) checks the same folder as a second opinion; [more below](#trivy). Then it marks the vulnerabilities that CISA lists as used by attackers, and adds the EPSS score, the chance of attacks in the next 30 days. When one of the two cannot be read, the report says so, and the update still goes ahead.
3. **Triage,** if it is on. An agent reads the code to find out whether each vulnerability affects the project. [More below](#triage).
4. **Look for decisions.** An update is left alone when its pull request is open and still good, when someone else pushed to it, or when a person closed it.
5. **Update.** The project's own package manager moves the vulnerable package to a fixed version, and the pull request names the version it chose. A new scan has to confirm that the vulnerability is gone.
6. **Test.** The project's tests run before and after, so a pull request can tell a broken update from tests that were broken already.
7. **Ask the agent,** if it is on, and only when an update breaks the tests or cannot be made. If there is still no update, it may prepare a [workaround](#workarounds).
8. **Publish.** Another job turns the results into pull requests and issues. If the tests fail only with the update, the pull request is a draft.

## Triage

The official rating says how bad a vulnerability can be, not whether it matters to your project. Triage answers that second question.

1. Vulnerabilities in tools that only development uses are left out, unless attackers use them. They have low priority, get no new issue, and still get updates.
2. For the rest, the agent gets the advisory and what is known about attacks. It reads the project's code and answers `affected`, `not affected` or `not sure`, with a reason and a proof.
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

## Workarounds

When a vulnerability affects the project and no update can be installed, the agent may write a small temporary change that keeps the weak part from being reached. Mendwire keeps the change only if:

- the project's tests pass without it and with it,
- it touches no lockfile, manifest, workflow, Git setting or agent instruction,
- a comment in the code names the vulnerability, so that somebody can remove it later.

It becomes a draft pull request with "Temporary workaround" in the title, and the issue stays open until the real update. In a public repository, such a pull request would show attackers the weak spot. There, Mendwire opens none and puts the change into the private tracking issue instead. The tests cannot prove that a workaround stops an attack, so review it with care.

## Why there are two jobs

Installing and testing a project runs code from many strangers. The design assumes that this code may be hostile.

| | `run` | `publish` |
| --- | --- | --- |
| Runs project code | yes | no |
| Can write to GitHub | no | yes |
| Input | your repositories | the saved results, checked as untrusted |

`publish` takes the list of repositories and the mode from the configuration, not from the results. It refuses changes to workflows, Git settings, agent instructions, `CODEOWNERS` and Mendwire's own configuration, and it refuses links and new executable files. It commits through GitHub's API, so nothing from the project runs there either.

The agent can only read and edit files in the checkout. For triage it can only read. Models from Anthropic run in Claude Code. All others get a few tools from Mendwire, which keep files like `.env` closed, hide common kinds of keys, and refuse links and protected files. It has no shell, no network tools and no GitHub token. Advisories, logs and code can contain text that is meant to trick it. The prompt says so, but the protection is that such a text can only change an answer: the proof is checked, the priority follows fixed rules, and nothing gets closed or merged.

The label `triage` works in two jobs as well: `triage --issue` reads and asks the agent, and `publish --issue` writes the comment.

**What remains:** the project's tests run in the same job as the read token and the agent's key. Mendwire does not pass these on, but hostile code on the same machine could look for them. So use a token that can only read, and a key with a low spending limit. And read every pull request before you merge it, above all changes by the agent.

## What leaves your machine

| Service | Receives |
| --- | --- |
| OSV.dev | names and versions of packages and runtimes, except `private_packages` |
| GitHub | which advisories, repositories and pull requests are read |
| Cloudflare Radar, cveawg.mitre.org, CISA, epss.empiricalsecurity.com | nothing about you: public pages and files are downloaded whole |
| Docker Hub | the image tags that an update would use |
| Package registries | what the package managers send during an update |
| Whoever runs your [model](agent.md): Anthropic, LLM Gateway and the provider behind it, or your own | the files the agent reads, and only when it is on |

## Trivy

With `trivy.enabled: true` in the central `mendwire.yml`, or with `check --trivy` for one project, Mendwire runs Trivy in a container before every scan and adds what it found. This needs Docker. `mendwire run` and `triage --issue` do it for each repository, and again after each update, because the first report still names the old version. The image and the vulnerability database are fetched once per run; a scan of authx then takes about one second.

In March 2026 attackers published hacked releases of Trivy and moved the tags of its GitHub Action. So Mendwire does not trust Trivy:

- The image is named by its digest, and `trivy.image` refuses a reference without one. A `mendwire.yml` inside a checked project cannot choose another image.
- The container cannot write to its own filesystem, has no capabilities, and gets no tokens. It runs as the user who runs Mendwire, never as root with more rights.
- Only the download of the database has a network. A scan has none. It reads the project and the database, and can only write its report, into a new, empty folder outside the project.
- The report is untrusted input: at most 64 MB, a plain file, in Trivy's schema version 2. What Docker and Trivy print goes to the log, never into a report or an issue.

Each entry joins the component that Mendwire found in the same file, so a vulnerability that both report is one finding. When a feed reports it too, Trivy only adds its name to the sources; its severity, fix and text never replace the feed's. Entries for files Mendwire does not read, such as Java or .NET, are kept as Trivy wrote them. Entries in folders that Mendwire leaves out, such as `node_modules` or `exclude_paths`, are dropped. Trivy is asked for development packages too (`--include-dev-deps`), because Mendwire lists them and marks them as such.

**If Trivy fails, the scan is incomplete.** That is the case when Docker is missing or stopped, the image or the database cannot be fetched, the scan ends with an error, or the report is missing, too large or not what Trivy writes. The problem names the step, `check` exits with 2, and `run` makes no updates for that repository. It never counts as "nothing found". On a computer without Docker, leave `trivy.enabled` off.

`check --trivy-report trivy.json` reads a report that you made yourself instead. Run Trivy on the same folder, so that the paths agree. The [tool examples](triage/tasks.md#tool-examples) show the commands.

## Limits

- Trivy only checks project folders, not `--rootfs`. With Docker that runs without root rights, the container's user may not be allowed to write the report; the scan then says that it failed.
- Only exact versions are checked. Dependencies without a lockfile, and tags such as `node:26`, are reported as not checked.
- Some briefings and advisories name no versions that a program can compare. They are listed as notes to check by hand.
- Base images outside the list in the [README](../README.md#what-it-understands) are not matched by their tag. Checking the built image with `--rootfs` covers the packages in them.
- A finding means that a vulnerable version is present, not that your project can be attacked through it. Triage helps to tell the difference, but the agent can be wrong, and it does not see the code of the packages themselves.

## The code

| Package | Does |
| --- | --- |
| `internal/inventory` | reads projects and container filesystems |
| `internal/source`, `internal/scan` | ask the sources, and merge the answers |
| `internal/version` | compares versions and reads version ranges |
| `internal/report` | writes tables, JSON, Markdown and SARIF |
| `internal/triage` | asks about findings, checks the proofs and sets the priorities |
| `internal/fix`, `internal/agent` | make updates, with or without help |
| `skills` | the instructions for the agent |
| `internal/llm`, `internal/trial` | talk to models of any provider, and test whether they are good enough |
| `internal/pipeline`, `internal/bundle` | handle many repositories, and save the results |
| `internal/proposal`, `internal/publish` | find, open and update pull requests |
| `internal/tracker` | keeps the issues and the weekly summary |
| `internal/cli` | the commands |
