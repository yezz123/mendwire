---
title: "Start a run when something happens"
sidebarTitle: "Start on news"
description: "Look for news every hour, and only start a run for the projects that are concerned."
icon: "bell-ring"
---

<Note>

This is newer than version 0.3.0. Until the next release, [build Mendwire yourself](./install.md#build-the-newest-version) to use it.

</Note>

A timed run checks everything, twice a day. When attackers begin to use a vulnerability in the morning, you may hear of it in the afternoon.

`mendwire news` closes this gap. It compares the packages that your last run found with what the sources say now, and names the projects for which a run is worth it now. It clones nothing, runs no code of your projects and asks no model. So you can start it often, and without news it costs you nothing but its own minute.

## What counts as news

| What happened | Counts |
| --- | --- |
| Attackers use a vulnerability in one of your packages, because it is new in CISA's list | always |
| Zero Wire begins to warn about one | always |
| A new vulnerability in one of your packages became known | from `fail_on` on, or when nobody has rated it yet |
| One that you have got a higher rating | when it reaches `fail_on` |
| Somebody pushed a change of a lockfile, or of another file that names what a project uses | with `--pushes` |

- **You hear of each only once.** A run that has seen it counts as well, and so does another name for the same vulnerability.
- **What you ignore is no news.** This is about `ignore` in [`mendwire.yml`](./configuration.md).
- **A source that does not answer is an error.** `mendwire news` then ends with exit code 2 and says which one it was, because there may be news that nobody can see. The next look finds it. News from the other sources still counts.
- **A project that no run has saved yet is not compared.** The text names it.

## Try it on your computer

Let a run save the packages. Then look:

```bash
mendwire run --packages mendwire-packages.json
```

```bash
mendwire news
```

With news, the text looks like this:

```text
| Repository | What is new |
| --- | --- |
| acme/shop | CVE-2026-1234 in `next@16.0.1`: attackers use it |

To look into it: `mendwire run --repository acme/shop`
```

`mendwire news` remembers what it told you in `mendwire-told.json`. Delete this file to hear of it again. [Commands](./commands.md#news) has all options.

## Set it up on GitHub

You need [the private repository](./setup.md) that runs Mendwire. No server and no webhook is necessary.

### 1. Let the run save the packages

Change `.github/workflows/mendwire.yml`. Another workflow has to be able to start it for some of the projects, and a run that waits must not lose its place:

```yaml
on:
  # Keep the lines that are here.
  workflow_call:
    inputs:
      repositories:
        description: Only these repositories, separated by commas
        type: string
        default: ""

concurrency:
  group: mendwire-${{ github.event.schedule == '41 6 * * 1' && 'digest' || 'run' }}
  queue: max # a run for one project must not take the place of one for all
```

In the job `run`, add a step before the one that calls Mendwire, change that one, and add another one after it:

```yaml
      # The packages of the last runs. A run for one project keeps those of the others.
      - uses: actions/cache/restore@55cc8345863c7cc4c66a329aec7e433d2d1c52a9 # v6.1.0
        with:
          path: ${{ runner.temp }}/packages.json
          key: mendwire-packages-${{ github.run_id }}-${{ github.run_attempt }}
          restore-keys: mendwire-packages-

      # In the step that calls mendwire run. Keep the other lines under env.
        env:
          REPOSITORIES: ${{ inputs.repositories }}
        run: >-
          exec mendwire run --output "$RUNNER_TEMP/results"
          --packages "$RUNNER_TEMP/packages.json" ${REPOSITORIES:+--repository "$REPOSITORIES"}
          --memory "$RUNNER_TEMP/memory.json" --summary "$GITHUB_STEP_SUMMARY"

      - uses: actions/cache/save@55cc8345863c7cc4c66a329aec7e433d2d1c52a9 # v6.1.0
        if: always()
        with:
          path: ${{ runner.temp }}/packages.json
          key: mendwire-packages-${{ github.run_id }}-${{ github.run_attempt }}
```

If your step has more options, such as `--allowance`, keep them.

Then start the workflow once by hand. Until it has ended, there is nothing to compare.

### 2. Look every hour

Save this as `.github/workflows/news.yml`:

```yaml
# Looks for news about the packages of the last run, and starts a run only for the
# projects that are concerned.
name: News

on:
  schedule:
    - cron: "17 * * * *"
  workflow_dispatch:

permissions:
  contents: read

jobs:
  # Asks no model, and runs no code of your projects.
  look:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    concurrency: mendwire-news # two looks at once could find the same news
    outputs:
      # Only news that is saved starts a run. Otherwise the next look would find it
      # again, and start another one.
      repositories: ${{ steps.saved.outputs.cache-hit == 'true' && steps.news.outputs.repositories || '' }}
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - uses: yezz123/mendwire/setup@v0.3.0 # the same version as in mendwire.yml
      - uses: actions/cache/restore@55cc8345863c7cc4c66a329aec7e433d2d1c52a9 # v6.1.0
        with:
          path: ${{ runner.temp }}/packages.json
          key: mendwire-packages-${{ github.run_id }}-${{ github.run_attempt }}
          restore-keys: mendwire-packages-
      - uses: actions/cache/restore@55cc8345863c7cc4c66a329aec7e433d2d1c52a9 # v6.1.0
        with:
          path: ${{ runner.temp }}/told.json
          key: mendwire-told-${{ github.run_id }}-${{ github.run_attempt }}
          restore-keys: mendwire-told-
      - name: Look for news
        id: news
        env:
          GITHUB_TOKEN: ${{ github.token }}
          MENDWIRE_READ_TOKEN: ${{ secrets.MENDWIRE_READ_TOKEN }} # only for --pushes
        run: >-
          mendwire news --pushes --packages "$RUNNER_TEMP/packages.json"
          --told "$RUNNER_TEMP/told.json" --summary "$GITHUB_STEP_SUMMARY"
      # Also when a source was down: the news from the others counts.
      - uses: actions/cache/save@55cc8345863c7cc4c66a329aec7e433d2d1c52a9 # v6.1.0
        if: ${{ !cancelled() && steps.news.outputs.repositories != '' }}
        with:
          path: ${{ runner.temp }}/told.json
          key: mendwire-told-${{ github.run_id }}-${{ github.run_attempt }}
      - name: Make sure that it is saved
        id: saved
        if: ${{ !cancelled() && steps.news.outputs.repositories != '' }}
        uses: actions/cache/restore@55cc8345863c7cc4c66a329aec7e433d2d1c52a9 # v6.1.0
        with:
          path: ${{ runner.temp }}/told.json
          key: mendwire-told-${{ github.run_id }}-${{ github.run_attempt }}
          lookup-only: true

  # The whole workflow Mendwire, for these projects.
  run:
    needs: look
    if: ${{ !cancelled() && needs.look.outputs.repositories != '' }}
    permissions:
      contents: read
      issues: write
    uses: ./.github/workflows/mendwire.yml
    with:
      repositories: ${{ needs.look.outputs.repositories }}
    secrets: inherit # zizmor: ignore[secrets-inherit] both files are in this repository
```

Leave out `--pushes` if your projects change their lockfiles many times a day. Each of these pushes starts a run, and a run can ask the agent.

Nobody has tried this workflow on GitHub yet. The commands in it are tested.

## What to know

- **Keep the timed runs.** GitHub can start a timed workflow late, or leave it out when there is a lot to do. Only a run also finds new secrets, unsafe workflows and mistakes in your own code.
- **In a public repository, GitHub stops timed workflows** after 60 days without activity. Your repository for Mendwire should be private anyway.
- **It uses minutes of GitHub Actions.** In a private repository, GitHub counts each started minute of a job. Once an hour is about 720 looks in a month. Every 15 minutes would be about 2,900, so check how many minutes your plan includes.
- **A run costs what it always costs.** [The limits](./agent.md#what-it-may-cost) for a run, and [for the month](./setup.md#a-limit-for-each-month), hold here too. The news itself needs no money.
- **When a run fails, nobody starts it again for the same news.** The next timed run checks everything.
- **The list of packages is not trusted.** The job that writes it also runs code of your projects. The worst that such code could do with it is to start a run that nobody needed, or to hide news until the next timed run. A name that is not in `mendwire.yml` never starts anything.
