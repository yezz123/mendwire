# How it works

## A run

1. **Inventory.** Mendwire clones each repository and reads its lockfiles, version files, Dockerfiles and Compose files. In `uv.lock` it also follows the project's dependencies, so each package is marked as running with the project or only in development tools, tests and docs.
2. **Match.** It asks each source about the exact versions, and merges entries that describe the same vulnerability. The highest severity counts, and the highest fixed version. `check --trivy-report` also reads a report that [Trivy](https://trivy.dev) wrote with `--format json`. Run Trivy on the same directory, so that the paths agree: each entry then joins the component Mendwire found in the same file, and a vulnerability that both report is one finding. When a feed reports it too, the report only adds Trivy to its sources; its severity, fix and text never replace the feed's. Entries for files Mendwire does not read, such as Java or .NET, are kept as Trivy wrote them. Then it marks the vulnerabilities that CISA lists as used by attackers, and adds the EPSS score, the chance of attacks in the next 30 days. When one of the two cannot be read, the report says so, and the update still goes ahead.
3. **Look for decisions.** An update is left alone when its pull request is open and still good, when someone else pushed to it, or when a person closed it.
4. **Update.** The project's own package manager moves the vulnerable package to a fixed version, and the pull request names the version it chose. A new scan has to confirm that the vulnerability is gone.
5. **Test.** The project's tests run before and after, so a pull request can tell a broken update from tests that were broken already.
6. **Ask the agent,** if it is on, and only when an update breaks the tests or cannot be made.
7. **Publish.** Another job turns the results into pull requests and issues. If the tests fail only with the update, the pull request is a draft.

## Why there are two jobs

Installing and testing a project runs code from many strangers. The design assumes that this code may be hostile.

| | `run` | `publish` |
| --- | --- | --- |
| Runs project code | yes | no |
| Can write to GitHub | no | yes |
| Input | your repositories | the saved results, checked as untrusted |

`publish` takes the list of repositories and the mode from the configuration, not from the results. It refuses changes to workflows, Git settings, agent instructions, `CODEOWNERS` and Mendwire's own configuration, and it refuses links and new executable files. It commits through GitHub's API, so nothing from the project runs there either.

The agent can only read and edit files in the checkout. It has no shell, no network tools and no GitHub token.

**What remains:** the project's tests run in the same job as the read token and the agent's key. Mendwire does not pass these on, but hostile code on the same machine could look for them. So use a token that can only read, and a key with a low spending limit. And read every pull request before you merge it, above all changes by the agent.

## What leaves your machine

| Service | Receives |
| --- | --- |
| OSV.dev | names and versions of packages and runtimes, except `private_packages` |
| GitHub | which advisories, repositories and pull requests are read |
| Cloudflare Radar, cveawg.mitre.org, CISA, epss.empiricalsecurity.com | nothing about you: public pages and files are downloaded whole |
| Docker Hub | the image tags that an update would use |
| Package registries | what the package managers send during an update |
| Anthropic | the files the agent reads, and only when it is on |

## Limits

- Mendwire never runs Trivy, it only reads the report. In March 2026 attackers published a malicious Trivy release and moved the tags of its GitHub Action, so pin Trivy to an exact version or digest, and run it without tokens.
- Only exact versions are checked. Dependencies without a lockfile, and tags such as `node:26`, are reported as not checked.
- Some briefings and advisories name no versions that a program can compare. They are listed as notes to check by hand.
- Base images outside the list in the [README](../README.md#what-it-understands) are not matched by their tag. Checking the built image with `--rootfs` covers the packages in them.
- A finding means that a vulnerable version is present, not that your project can be attacked through it.

## The code

| Package | Does |
| --- | --- |
| `internal/inventory` | reads projects and container filesystems |
| `internal/source`, `internal/scan` | ask the sources, and merge the answers |
| `internal/version` | compares versions and reads version ranges |
| `internal/report` | writes tables, JSON, Markdown and SARIF |
| `internal/fix`, `internal/agent` | make updates, with or without help |
| `internal/pipeline`, `internal/bundle` | handle many repositories, and save the results |
| `internal/proposal`, `internal/publish` | find, open and update pull requests |
| `internal/tracker` | keeps the issues and the weekly summary |
| `internal/cli` | the commands |
