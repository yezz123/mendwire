---
title: "Look after many repositories"
sidebarTitle: "Many repositories"
description: "One private repository checks all your others, keeps issues, and opens tested pull requests."
icon: "boxes"
---

Do you only want to check one project? Then [this page](./check.md) is enough.

Mendwire runs from one private repository. Create it and copy [the example](https://github.com/yezz123/mendwire/tree/main/examples/central) into it, with the folder `.github`. Keep it private, because its summaries and issues show which projects are vulnerable. This page calls it `acme/security`.

Leave out `.github/workflows/eval.yml`. It is only for [the eval](./eval.md), which measures the agent, and it fails until you have [set that up](./eval.md#set-it-up).

| You want | You need |
| --- | --- |
| <Icon icon="file-text" /> reports and issues | nothing |
| <Icon icon="git-pull-request" /> pull requests | the secret `MENDWIRE_WRITE_TOKEN` |
| <Icon icon="lock" /> private repositories | the secret `MENDWIRE_READ_TOKEN` |
| <Icon icon="bot" /> the agent | the key of an AI model |

## 1. Reports

List your repositories in `mendwire.yml`. If one of them is private, save [a token to read it](#private-repositories) first. Then start the **Mendwire** workflow by hand or wait for the next timed run. The result is in the run's summary.

A timed run comes twice a day. To hear of urgent news sooner, let [a small job look every hour](./news.md). It starts a run only for the projects that are concerned.

## 2. Tracking issues

Set `tracker.repository` to this same repository. Mendwire then keeps one issue there for each vulnerability that [counts](./configuration.md#what-counts), and posts a summary on Mondays. GitHub's built-in token is enough. Give each repository an [`owner`](./configuration.md#owners-and-deadlines), who gets its new issues.

## 3. Pull requests

The built-in token cannot reach your other repositories, so pull requests need a token of yours. [Create one](https://github.com/settings/personal-access-tokens/new?name=Mendwire&description=Opens+pull+requests+with+security+updates&expires_in=90&contents=write&pull_requests=write), choose the owner of the repositories as **Resource owner**, select the repositories it may change, and save it. The command asks for the token:

```bash
gh secret set MENDWIRE_WRITE_TOKEN --repo acme/security
```

Or save the token that the `gh` command already has. This is quicker, but that token can write to all your repositories:

```bash
gh auth token | gh secret set MENDWIRE_WRITE_TOKEN --repo acme/security
```

Only the jobs `publish` and `digest` get this token, and they never run code from your projects.

Then turn pull requests on, and say how to test each project:

```yaml
mode: pull-request
repositories:
  - name: acme/web
    test:
      - npm ci
      - npm test
```

Begin with the command that installs the packages: before each test run, Mendwire deletes all files that Git ignores.

The pull requests are opened in your name. You can merge them, but not approve them. If the tests need more than Node.js, uv and Go, install it in the `run` job of [the workflow](https://github.com/yezz123/mendwire/blob/main/examples/central/.github/workflows/mendwire.yml).

A run has almost two hours. After that it stops, and only the projects that are done by then get their updates. If yours need longer, raise both numbers behind `timeout-minutes` in that job. GitHub allows six hours.

### A GitHub App instead of tokens

A GitHub App belongs to you, reaches only the repositories that you choose, and gives out tokens that last an hour. Its pull requests come from the app, so you can also approve them. Mendwire makes one with you:

```bash
mendwire access create-app
```

This opens a page that leads to GitHub's form, which is filled in already. You confirm it there, and then choose the repositories. Add `--org acme` for an organization. For the account `acme`, the app is called `mendwire - acme`. You can change that in the form. GitHub allows 34 characters, so Mendwire cuts a long name.

The app is private, has no webhook, and asks for this:

| Permission | Level | What Mendwire does with it |
| --- | --- | --- |
| Metadata | read | finds the repositories. Every app has it |
| Contents | read and write | reads the code, and writes the branches of its pull requests |
| Pull requests | read and write | opens and updates its pull requests |
| Issues | read and write | keeps the issues of [the tracker](#2-tracking-issues) |
| Actions | read | reads the logs of failed checks |
| Workflows | read and write | [repairs workflows](#repairs-of-workflows), if you turn that on. `--workflows=false` leaves it out |

Its key is saved in the settings folder of your user, and never in a repository. Anybody who can read your files can use it.

GitHub takes the logo of an app only from a person. The last page has the logo of Mendwire to download, and a link to the settings of the app. Upload it there, under **Display information**.

<Note>

The logo and this kind of name are newer than version 0.3.0. The permission for workflows is, too: in version 0.3.0, only `create-app --workflows` asks for it.

</Note>

On your computer, `mendwire publish` now uses the app. `mendwire run` uses it too, with a token that can only read.

In a workflow, let [GitHub's own action](https://github.com/actions/create-github-app-token) make the token. Create a private key for the workflow on the app's settings page, and save it as a secret of `acme/security`. In the job `publish`, make a token from it, and give that to the step as `MENDWIRE_WRITE_TOKEN`. Keep the key out of the job `run`, where code from strangers runs. That job can take longer than such a token lasts, so give it `MENDWIRE_READ_TOKEN`.

### Repairs of workflows

With [`fix_workflows`](./configuration.md#repairs-of-workflows), Mendwire also changes files in `.github/workflows`. GitHub has a permission of its own for that. Without it, these pull requests fail, and all others still work. Add it to the key that you use:

| Key | What to do |
| --- | --- |
| a new GitHub App | `mendwire access create-app` asks for it |
| a GitHub App that you have | On GitHub, open **Settings**, **Developer settings**, **GitHub Apps**, and **Edit** the app. For an organization, begin in its settings. Under **Permissions & events**, **Repository permissions**, set **Workflows** to **Read and write**, and save. Then accept the new permission: open **Settings**, **Applications**, **Configure**, and review the request there |
| `MENDWIRE_WRITE_TOKEN` | [create a new token](https://github.com/settings/personal-access-tokens/new?name=Mendwire&description=Opens+pull+requests+with+security+updates&expires_in=90&contents=write&pull_requests=write&workflows=write), or set **Workflows** to **Read and write** in the old one |
| the login of `gh` | `gh auth refresh --scopes workflow` |

`mendwire access` says whether it worked. For a GitHub App, it also says which of the two steps is missing, and links to it. For some tokens GitHub does not tell, and then it says so, and you have to look at the settings of the token. The built-in `GITHUB_TOKEN` of a workflow can never change workflows. [Safety and privacy](./safety.md#the-exception-for-workflows) says what the permission allows.

### On your own computer

```bash
mendwire access
```

This shows what Mendwire can reach from here: the login of the [`gh`](https://cli.github.com) command, your GitHub Apps, every repository in `mendwire.yml`, and the keys and programs that it needs. It changes nothing.

`publish` takes the first of these that it finds: `MENDWIRE_WRITE_TOKEN`, a GitHub App of the repository's owner, the login of `gh`. It says which one it uses. `run` never takes the login of `gh`, because that can write.

### Private repositories

Save [a second token](https://github.com/settings/personal-access-tokens/new?name=Mendwire+read&description=Reads+the+repositories&expires_in=90&contents=read&pull_requests=read&actions=read) as `MENDWIRE_READ_TOKEN`, with the same **Resource owner**. For public repositories it is optional: it lets the agent read the log when their CI fails, and hear [what you ask for](./how-it-works.md#when-you-want-something-else) in a pull request.

**Never use the write token here.** The `run` job installs and tests your projects, so code from strangers runs beside this token. GitHub hides secrets in logs, but not from that code.

## 4. The agent, if you want it

[Choose a model](./agent.md#choose-a-model), create a key with a low spending limit, and save it. For a model from Anthropic:

```bash
gh secret set ANTHROPIC_API_KEY --repo acme/security
```

For LLM Gateway, the name is `LLM_GATEWAY_API_KEY`. Then turn on one job or both:

```yaml
triage:
  mode: watch     # finds out what affects you; later suggest, then lead
agent:
  enabled: true   # repairs updates that break the tests, and your own code if you want
```

Triage costs at most $2 in a run, and repairs at most $6 for each repository. [Configuration](./configuration.md#triage) explains the modes. Agents can also look for [missing access checks](./configuration.md#access-checks), with a limit of its own.

To try triage on your computer first, run this in a project. Without a key it uses the login of the `claude` command. No tool looks for secrets here, so the agent may read a file that holds one:

```bash
mendwire triage --max-cost 1
```

### A limit for each month

<Note>

This limit is newer than version 0.3.0. Until the next release, [build Mendwire yourself](./install.md#build-the-newest-version) to use it.

</Note>

Name the most that all runs together may spend in a month:

```yaml
limits:
  monthly_usd: 50
```

A run cannot see what the others have spent, because its token must not reach your issues. So the workflow needs one job more, before the job `run`:

```yaml
  # Sets a part of the month's money aside for this run. It can write to the
  # issues, and runs no code of your projects.
  reserve:
    if: github.event.schedule != '41 6 * * 1' # the same as in the job run
    runs-on: ubuntu-latest
    timeout-minutes: 10
    permissions:
      contents: read
      issues: write
    outputs:
      allowance: ${{ steps.money.outputs.allowance }}
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - uses: yezz123/mendwire/setup@v0.3.0 # the same version as in the other jobs
      - id: money
        env:
          GITHUB_TOKEN: ${{ github.token }}
          # Only used when the issues are in another repository.
          MENDWIRE_WRITE_TOKEN: ${{ secrets.MENDWIRE_WRITE_TOKEN }}
        run: |
          allowance=$(mendwire costs reserve --for run)
          echo "allowance=$allowance" >> "$GITHUB_OUTPUT"
```

The jobs `run` and `publish` get what it printed:

```yaml
  run:
    needs: reserve
    # Also when nobody could set money aside. Then the run does without the agent.
    if: ${{ !cancelled() && github.event.schedule != '41 6 * * 1' }}
    # In the step that calls mendwire run:
        env:
          ALLOWANCE: ${{ needs.reserve.outputs.allowance || 'missing' }}
        run: >-
          exec mendwire run --allowance "$ALLOWANCE" --output "$RUNNER_TEMP/results"
          --memory "$RUNNER_TEMP/memory.json" --summary "$GITHUB_STEP_SUMMARY"

  publish:
    needs: [reserve, run]
    # In the step that calls mendwire publish:
        env:
          ALLOWANCE: ${{ needs.reserve.outputs.allowance || 'missing' }}
        run: mendwire publish --allowance "$ALLOWANCE" --input "$RUNNER_TEMP/results"
```

Keep the other lines of these jobs, also those under `env`. The other workflows need the same, with other names:

| Workflow | `--for` | The job that asks the agent | The job that publishes |
| --- | --- | --- | --- |
| `mendwire.yml` | `run` | `run` | `publish` |
| `triage.yml` | `issue` | `look` | `answer` |
| `eval.yml` | `eval-weekly`, `eval-monthly` or `eval-change`, as in `--run` | `eval` | `eval-report` |

Until a workflow has the job, its agent does no work, and each run says so.

[What it may cost](./agent.md#a-limit-for-each-month) explains the rules, and what to do after a run that was stopped.

## Working with the pull requests

| You | Mendwire |
| --- | --- |
| merge it | marks the vulnerability as resolved in the next run |
| push to the branch | leaves the branch to you |
| [ask for something else](./how-it-works.md#when-you-want-something-else) | changes the pull request in the next run, or answers why not |
| close it | waits until a vulnerability needs a newer version. [A team of agents](./memory-database.md#what-people-decided) can also learn why |
| never want it | add the vulnerability to `ignore`, with a reason |
| do nothing, and the project's CI fails | repairs the update, or makes it a draft and says why |
| merge a workaround | keeps the issue open until the real update |
