# Setup

Mendwire runs from one repository, which holds `mendwire.yml` and the workflow. Keep that repository private: its run summaries, artifacts and issues show which of your projects are vulnerable.

## 1. Reports

Nothing to set up. List your repositories in `mendwire.yml` and start the **Mendwire** workflow by hand, or wait for the next morning. The result is in the run's summary.

For private repositories, add a secret named `MENDWIRE_READ_TOKEN`: a fine-grained personal access token for those repositories, with read access to **Contents** and **Pull requests** and nothing else.

## 2. Pull requests and tracking issues

Mendwire needs a GitHub App of your own to write. Pull requests opened with the default workflow token would not start your CI.

1. [Create a GitHub App](https://github.com/settings/apps/new). Turn the webhook off, and allow these repository permissions: **Contents**, **Pull requests** and **Issues**, each read and write.
2. Generate a private key for the app.
3. Install the app on the repositories in `mendwire.yml` and on this one.
4. In this repository's settings, under **Secrets and variables > Actions**, add the variable `MENDWIRE_APP_CLIENT_ID` and the secret `MENDWIRE_APP_PRIVATE_KEY`.

The tracking issues and the Monday summary start now, in both modes. To get pull requests too, set `mode: pull-request`, and give each repository the commands that test it:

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

## 3. The agent, if you want it

Some updates need changes to your code. With `agent.enabled: true`, Claude Code edits the project when an update breaks its tests or cannot be made, and the tests run again.

1. Create an API key with a low spending limit, only for this.
2. Add it as the secret `ANTHROPIC_API_KEY`.
3. Set `agent.enabled: true`.

By default one repository can cost at most $6 in a run: 3 attempts of $2. An update that the agent could not solve is left alone for a week.

## Working with the pull requests

| You | Mendwire |
| --- | --- |
| merge it | marks the vulnerability as resolved in the next run |
| push to the branch | leaves the branch to you |
| close it | does not propose that version again, but does propose a newer one |
| never want it | add the vulnerability to `ignore`, with a reason |

Mendwire updates an open pull request when a newer fix or another vulnerability appears, or when it no longer merges cleanly.
