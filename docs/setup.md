# Setup

Mendwire runs from one repository, which holds `mendwire.yml` and the workflow. Keep that repository private: its run summaries, artifacts and issues show which of your projects are vulnerable.

## 1. Reports

Nothing to set up. List your repositories in `mendwire.yml` and start the **Mendwire** workflow by hand, or wait for the next timed run. The result is in the run's summary.

For private repositories, add a secret named `MENDWIRE_READ_TOKEN`: a fine-grained personal access token for those repositories, with read access to **Contents** and **Pull requests** and nothing else.

## 2. Tracking issues

Nothing to set up. Mendwire keeps one issue for each vulnerability in `tracker.repository`, and posts a summary on Mondays. It uses the token that GitHub gives every workflow. That token only works in the repository that runs the workflow, so `tracker.repository` has to be this one.

## 3. Pull requests

Pull requests go to your other repositories, which the built-in token cannot reach. They need one personal access token. There is no app to create or install.

1. [Create the token](https://github.com/settings/personal-access-tokens/new?name=Mendwire&description=Opens+pull+requests+with+security+updates&expires_in=90&contents=write&pull_requests=write). The link fills in the name, 90 days, and write access to **Contents** and **Pull requests**.
2. Under **Repository access**, choose **Only select repositories** and pick the ones in `mendwire.yml`.
3. Save the token as a secret of this repository. The command asks for the value, so it stays out of your shell history:

```bash
gh secret set MENDWIRE_WRITE_TOKEN --repo yezz123/mendwire
```

The pull requests are opened in your name, so your CI starts by itself. You can merge them, but you cannot approve your own, so a rule that asks for an approval needs a second person. One token covers the repositories of one owner. When it expires, the **publish** job fails and says so.

Then set `mode: pull-request`, and give each repository the commands that test it:

```yaml
mode: pull-request
repositories:
  - name: acme/web
    test:
      - npm ci
      - npm test
```

Without `test`, pull requests say that nothing was tested.

If your tests need more than Node.js, uv and Go, install it in the `run` job of [the workflow](../.github/workflows/mendwire.yml).

## 4. The agent, if you want it

The agent has two jobs, and you can turn on either one alone. First [choose a model](agent.md#choose-a-model). Then create an API key with a low spending limit, only for this, and save it as a secret. For a model from Anthropic:

```bash
gh secret set ANTHROPIC_API_KEY --repo yezz123/mendwire
```

For a model through LLM Gateway:

```bash
gh secret set LLM_GATEWAY_API_KEY --repo yezz123/mendwire
```

**Triage** finds out which vulnerabilities affect your projects. Turn it on in three steps, and go on when you trust the answers:

```yaml
triage:
  mode: watch   # then suggest, then lead
```

[Configuration](configuration.md#triage) says what each mode does. All repositories together cost at most $2 in a run. The label `triage` works on issues as soon as the key is there, also with `mode: "off"`. Each use has its own limit of $2.

**Fixing** helps when an update breaks the tests or cannot be made. The model edits the project, and the tests run again:

```yaml
agent:
  enabled: true
```

By default one repository can cost at most $6 in a run: 3 attempts of $2. An update that the agent could not solve is left alone for a week.

To try triage on your own computer first, run it in a checkout. Models from Anthropic use the login of the `claude` command if there is no key:

```bash
mendwire triage --max-cost 1
```

## Working with the pull requests

| You | Mendwire |
| --- | --- |
| merge it | marks the vulnerability as resolved in the next run |
| push to the branch | leaves the branch to you |
| close it | does not propose that version again, but does propose a newer one |
| never want it | add the vulnerability to `ignore`, with a reason |
| merge a workaround | keeps the issue open until the real update, and does not propose the workaround again |

Mendwire updates an open pull request when a newer fix or another vulnerability appears, or when it no longer merges cleanly.
