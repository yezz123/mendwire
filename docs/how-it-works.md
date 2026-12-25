---
title: "How it works"
description: "What happens in a run, how the priorities are set, and where the limits are."
icon: "workflow"
---

This page is for you if you want to know exactly what Mendwire does. [Safety and privacy](./safety.md) explains who may do what, and what is sent where.

## A run

1. **Read.** Mendwire clones each repository and reads its lockfiles, version files, Dockerfiles and Compose files. It marks packages that only development uses. If it cannot tell, the package counts as used by the project.
2. **Match.** It asks each source about the exact versions, and merges entries for the same vulnerability. The highest severity and the highest fixed version count. Then it adds what CISA and EPSS know about attacks.
3. **Triage,** if it is on. An agent finds out whether each vulnerability [affects the project](#triage). With [a plan](./plan.md), a lead agent decides which repository and which questions come first.
4. **Look at open pull requests.** One that is still good stays as it is. If it fixes only a part or breaks the tests, each run tries again, without the agent, and changes it once it gets further. If a person pushed to it, Mendwire leaves it alone. It does not propose a version again that a person closed, unless that one fixed only a part and now more can be fixed. Behind the limit of `pull_requests` it makes no new ones and changes no open ones, but still looks at their checks.
5. **Update.** Only a vulnerability that [counts](./configuration.md#what-counts) gets one. The project's own package manager makes it. A new scan has to confirm that the vulnerability is gone. If that cannot be checked, the result is `unknown`, and the next run tries again.
6. **Test.** The tests run before and after, to tell a broken update from tests that were broken already. They find the update committed, as in a pull request.
7. **Ask the agent,** if it is on, and only when the update fails.
8. **Publish.** Another job opens the pull requests and issues. An update that breaks the tests is a draft until they pass.

The summary on the page of the run shows what went wrong, how each update ended, and which urgent vulnerabilities got no update.

## Triage

A rating says how bad a vulnerability can be, not whether it matters to your project. Triage answers that.

The agent reads the advisory and the code, and answers `affected`, `not affected` or `not sure`, with a reason and a proof. A proof is a line of the project's code, or a search that finds nothing in it. Documentation, lists of packages, and folders such as `node_modules` and `target` do not count. Mendwire looks up each proof; without a good one, the answer becomes `not sure`. Then fixed rules set the priority:

| Priority | When |
| --- | --- |
| critical | attackers already use it |
| high | it affects the project and is easy to reach; or attackers use it, but only development tools have it or the agent says "not affected" |
| medium | it affects the project, but is hard to reach |
| low | only development tools have it, or the agent says "not affected" |
| the official rating | the agent is not sure, does not know how easy it is to reach, or gave no answer |

If it affects the project, the official rating moves this a little: a critical one is critical when easy to reach and high when hard to reach, and a low one is medium or low.

Vulnerabilities in development tools skip the agent and get no new issue, unless attackers use them. They still get updates.

An answer is kept for 30 days, or 7 days for `not sure` and for one that [a second agent](#a-second-agent-doubts-each-answer) should have looked at, but could not. Mendwire asks again earlier when the version, the advisory or the code in the proof changes. In our tests, an answer cost 4 to 5 cents, without the second look. A question about one package can cost up to $1, or what you set as [`triage.max_question_usd`](./configuration.md#triage). One that the agent cannot finish with that rests for 7 days, also when you raise the limit, and an earlier answer stays. When the limit of a run is used up, the rest waits for the next run.

### A second agent doubts each answer

This is off until you turn it on, because it costs more and nobody has measured yet what it adds:

```yaml
triage:
  second_look: true
```

After an answer has passed the check, a second agent gets it. It did not do the work, and its job is to prove the answer wrong. This is a rule in Mendwire, so no agent can leave it out.

| The second agent | What happens |
| --- | --- |
| comes to the same answer | the answer stays |
| has a doubt, but no proof that Mendwire can look up | the answer stays, and you see the doubt |
| proves something else | an agent sees both sides and answers once more, and that answer counts |
| proves "affected", and the last answer is still "not affected" | the answer becomes `not sure`, and a person looks at both sides |
| could not look, because the money was used up or it failed | the answer stays for 7 days, and says so |

- **You see it** in the issue, in the output of `mendwire triage`, and as `second_look` in its JSON. A pull request and the summary of a run only show a doubt, a changed answer, or that nobody could look. When an answer changed, you see the first one with its reason and proof, so "affected" never goes away unseen.
- **It costs more.** Every question needs a second job, and a dispute a third one. All of them share what [a question may cost](./configuration.md#triage). When too little is left for the second agent, the answer says that nobody could look, so raise `max_question_usd` if you see that often. Nobody has measured yet how much it adds, or how many mistakes it finds: the arm `single-second-look` of [the eval](./eval.md) does.
- **It is no guarantee.** Both agents use the same model, and can make the same mistake. In versions newer than 0.3.0, the second one can have [a model of its own](./agent.md#a-model-for-each-job).
- An answer from before you turned this on keeps its time, and gets no second look until it ends.
- For [mistakes in your own code](./what-it-checks.md#a-second-agent-doubts-harmless), it only doubts the answer `harmless`.
- `mendwire triage DIR` ignores the setting in a file that it only found in the project, because whoever wrote that file does not pay. `mendwire models test` never uses a second agent, because it tests one model alone.

### What you decide

**A person decides.** An answer never closes an issue. To confirm "not affected", add the entry from the issue to `ignore` in a pull request. It ends after six months.

**Correct an answer.** Begin a comment under Mendwire's own issue with `/correct affected` or `/correct not affected`, and say why below. [The next answers take that into account](./memory.md#when-an-answer-is-wrong), also those about other projects. This is newer than version 0.3.0.

**Ask again.** Write what you know in a comment, or in an issue of your own, and add the label `triage`. The agent answers in a comment. With `suggest` or `lead`, the priority in Mendwire's own issue changes too. If a run has changed the issue in the meantime, that happens in the next run. The text of its own issues is written again in each run, so notes only stay in comments. Leave secrets out: Mendwire hides only common kinds of keys.

## When the CI of the project fails

Mendwire reads the result of GitHub Actions on its open pull requests, and leaves out jobs that also fail without the update. For the others, the agent gets the end of the log and repairs the update. If that does not help, or the agent is off, the pull request becomes a draft, and a comment says which checks fail. It waits while a workflow still runs, on the pull request or for the first time on the base commit, and while nothing fails but a workflow was cancelled or needs an approval.

## When you want something else

You can ask for a change in an open pull request of Mendwire, as you would ask a colleague:

- **Request changes in a review**, with comments on lines if you like.
- **Or begin a comment with `/change`**, and say below what you want. GitHub lets nobody request changes in a pull request of their own, and with your token [the pull requests are yours](./setup.md#3-pull-requests).

```text
/change Keep the old name of the function, and only change what it calls.
```

In the next run, the agent reads what you want, changes the pull request or answers why not. To not wait, start the workflow by hand. This needs `agent.enabled` and `mode: pull-request`, and is newer than version 0.3.0.

- **It only hears people who may push to the repository.** Mendwire asks GitHub for each of them. Comments of strangers and bots start nothing.
- **A wish gives no rights.** The change has to pass the same checks as every update. It is thrown away when the tests fail that passed before, when a known vulnerability would come back, or when it touches a [protected file](./safety.md#files-that-it-never-changes). A comment then says so.
- **You get a new commit and a comment.** Nobody has reviewed the commit yet, so look at it as at every other one.
- **It ends after three rounds.** Then a person has to do the rest. [`agent.review_rounds`](./configuration.md) sets another number, and 0 turns this off. Every round may cost what [an attempt](./configuration.md) may.
- **It can wait for a yes.** With [`ask_first`](./steer.md#say-yes-before-a-job-begins), the person who starts the run decides whether the agent begins.
- **Your own commits stay.** When somebody else has pushed to the pull request, Mendwire leaves it alone, unless you ask for a change there. Then its commit goes on top of yours.
- **A new version starts again.** When a newer update replaces the pull request, the changes from your reviews are gone. The pull request says so, and if a round is left, the agent works on your wishes again.
- Edit no wish that has an answer, because Mendwire does not look at it again. Write a new one.
- Pull requests about [workflows](./configuration.md#repairs-of-workflows) and [secrets](./configuration.md#revoked-secrets) do not listen, because no model writes them. Those with [repairs of your own code](./configuration.md#repairs-of-your-own-code) do not listen yet either.

## Other tools

Trivy, Gitleaks, zizmor and Opengrep run in containers before any code of the project, without network, tokens or write access. Each image is fixed by its checksum in [one file](https://github.com/yezz123/mendwire/blob/main/internal/scanner/Dockerfile), because attackers published a malicious Trivy release in March 2026. Opengrep has no image of its own, so Docker makes one from [its program](https://github.com/yezz123/mendwire/blob/main/internal/scanner/opengrep.Dockerfile), which is fixed by its checksum too. If Trivy fails, no update is made and no issue is closed.

With [`fix_workflows`](./configuration.md#repairs-of-workflows), `run` tries the repairs of the workflows in its copy of the project, asks zizmor again, and takes them back. It only saves which problems can be repaired. `publish` makes the repairs again from the project's own files.

Mendwire reads only the rule and the place from Gitleaks, never the secret. Only when you say that one is [revoked](./configuration.md#revoked-secrets), it reads the text in this place to replace it. No report, issue, log or saved result has this text. But the pull request [shows the old line](./safety.md#leaked-secrets), as every change on GitHub does. It does not read the parts of your files that the other reports quote either. The agent cannot open a file with a secret, and does not start when Gitleaks fails. But Gitleaks can miss one, and the output of a failed test goes to the agent and into the pull request, where only common kinds of keys are hidden.

`check --trivy-report` reads your own report, made with `--format json` on the same directory.

With [`access_checks`](./configuration.md#access-checks), agents look for places that somebody can use who should not. They only read, after the other tools and before any code of the project runs. `publish` takes a mistake only when its whole way is there and a second agent has looked. When nobody has finished with a file, an older mistake in it stays in the issue.

With [`fix_code`](./configuration.md#repairs-of-your-own-code), the agent writes a test and then a repair for a mistake in your own code. This happens after the updates, in the same job. Opengrep then looks at the whole project again. `publish` cannot run a test or Opengrep, so it only checks that the change has [the form of a repair](./safety.md#repairs-of-your-own-code).

## Workarounds

When a vulnerability affects the project and no update can be installed, the agent may write a small temporary change. Mendwire keeps it only if the tests pass without it and with it, it touches no lockfile, manifest or [protected file](./safety.md#files-that-it-never-changes), and a comment names the vulnerability.

It becomes a draft pull request, and the issue stays open until the real update. For a public repository, the change goes into the private issue instead, because a pull request would show attackers the weak spot. Tests cannot prove that a workaround stops an attack, so review it with care.

## Limits

- Only exact versions are checked. Dependencies without a lockfile, and tags such as `node:26`, are reported as not checked. A `go.mod` for Go 1.16 or older does not list all indirect dependencies, and is reported too; `go mod tidy -go=1.17` adds them.
- When a lockfile of npm, Yarn, Bun, Poetry, PDM or Pipenv has the address of a package, the release in that address counts, because that one gets installed. When the address names none, like that of a Git repository, Mendwire has to believe the version next to it. In a `requirements.txt` no version stands there, so such a line is reported as not checked. So is an entry of `yarn.lock` that has only such an address, and no name.
- When CISA's list cannot be read, `check`, `fix` and `triage` exit with 2. For `check`, `--allow-partial` lets it pass.
- When an advisory does not say clearly whether your version is affected, you get a note to check it by hand. A note never fails a check.
- Base images outside [the list](./what-it-checks.md#official-images) are not matched by their tag. Check the built image with `--rootfs`.
- Mendwire does not change `replace` lines in `go.mod`, requirements with hashes, an address or a local file, or image tags with a build number, such as `21.0.5_11-jre`. The summary of the run says so.
- For your own code, Mendwire only finds [the mistakes that its rules describe](./what-it-checks.md#mistakes-in-your-own-code). [Not yet](./what-it-checks.md#not-yet) lists what is missing.
- Gitleaks looks at the current files. It only reads [older commits](./what-it-checks.md#secrets-in-older-commits) if you ask for it.
- Only GitHub Actions is read, no other CI service.
- An update that changes more than 32 MB is not proposed.
- An update needs a person when it changes a [protected file](./safety.md#files-that-it-never-changes), such as a lockfile in `.github`, or a `CLAUDE.md` that `go mod vendor` copies. The summary of the run names the file.
- A finding means that a vulnerable version is present. The agent can be wrong about whether it affects you, and does not see the code of the packages themselves.
