# Setup

This page sets up Mendwire to look after many repositories. To check a single project, the [README](../README.md#quick-start) is enough.

Mendwire runs from one private repository. Create it and copy [the example](../examples/central) into it, with the folder `.github`. Keep it private, because its summaries and issues show which projects are vulnerable. This page calls it `acme/security`.

Leave out `.github/workflows/eval.yml`. It is only for [the eval](eval.md), which measures the agent, and it fails until you have [set that up](eval.md#set-it-up).

| You want | You need |
| --- | --- |
| reports and issues | nothing |
| pull requests | the secret `MENDWIRE_WRITE_TOKEN` |
| private repositories | the secret `MENDWIRE_READ_TOKEN` |
| the agent | the key of an AI model |

## 1. Reports

List your repositories in `mendwire.yml`. If one of them is private, save [a token to read it](#private-repositories) first. Then start the **Mendwire** workflow by hand or wait for the next timed run. The result is in the run's summary.

## 2. Tracking issues

Set `tracker.repository` to this same repository. Mendwire then keeps one issue there for each vulnerability that [counts](configuration.md#what-counts), and posts a summary on Mondays. GitHub's built-in token is enough. Give each repository an [`owner`](configuration.md#owners-and-deadlines), who gets its new issues.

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

The pull requests are opened in your name. You can merge them, but not approve them. If the tests need more than Node.js, uv and Go, install it in the `run` job of [the workflow](../examples/central/.github/workflows/mendwire.yml).

A run has almost two hours. After that it stops, and only the projects that are done by then get their updates. If yours need longer, raise both numbers behind `timeout-minutes` in that job. GitHub allows six hours.

### Private repositories

Save [a second token](https://github.com/settings/personal-access-tokens/new?name=Mendwire+read&description=Reads+the+repositories&expires_in=90&contents=read&pull_requests=read&actions=read) as `MENDWIRE_READ_TOKEN`, with the same **Resource owner**. For public repositories it is optional: it lets the agent read the log when their CI fails.

**Never use the write token here.** The `run` job installs and tests your projects, so code from strangers runs beside this token. GitHub hides secrets in logs, but not from that code.

## 4. The agent, if you want it

[Choose a model](agent.md#choose-a-model), create a key with a low spending limit, and save it. For a model from Anthropic:

```bash
gh secret set ANTHROPIC_API_KEY --repo acme/security
```

For LLM Gateway, the name is `LLM_GATEWAY_API_KEY`. Then turn on one job or both:

```yaml
triage:
  mode: watch     # finds out what affects you; later suggest, then lead
agent:
  enabled: true   # repairs updates that break the tests
```

Triage costs at most $2 in a run, and repairs at most $6 for each repository. [Configuration](configuration.md#triage) explains the modes.

To try triage on your computer first, run this in a project. Without a key it uses the login of the `claude` command. No tool looks for secrets here, so the agent may read a file that holds one:

```bash
mendwire triage --max-cost 1
```

## Working with the pull requests

| You | Mendwire |
| --- | --- |
| merge it | marks the vulnerability as resolved in the next run |
| push to the branch | leaves the branch to you |
| close it | waits until a vulnerability needs a newer version |
| never want it | add the vulnerability to `ignore`, with a reason |
| do nothing, and the project's CI fails | repairs the update, or makes it a draft and says why |
| merge a workaround | keeps the issue open until the real update |
