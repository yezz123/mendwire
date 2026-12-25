---
title: "Check every pull request"
sidebarTitle: "Pull requests"
description: "The GitHub Action stops a pull request that adds a vulnerability."
icon: "git-pull-request"
---

The action checks a project in a workflow, and fails the job when something serious is found. It only reads. The version after the `@` is the version of Mendwire.

```yaml
name: Mendwire
on: pull_request
permissions:
  contents: read
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          fetch-depth: 2 # for only-new
      - uses: yezz123/mendwire@v0.2.0
        with:
          only-new: "true"
```

## Inputs

All of them are optional.

| Input | Default | What it does |
| --- | --- | --- |
| **What to check** | | |
| `directory` | `.` | The folder of the project. |
| `rootfs` | | The folder with the unpacked files of an image, to check that and not a project. |
| `config` | `mendwire.yml` in the folder, if there is one; with `rootfs` none | The [configuration](./configuration.md) file. |
| `trivy-report` | | A JSON report by Trivy about the same folder, to add what it found. |
| `also` | | What else to look for [in the project's own files](#look-for-secrets-and-unsafe-settings): `secrets`, `workflows`, `infrastructure` and `code`, with commas or spaces between them. |
| **What fails the job** | | |
| `fail-on` | the configuration, or else `high` | The lowest severity that fails the job: `low`, `medium`, `high` or `critical`. |
| `ignore-unfixed` | the configuration, or else `false` | With `true`, a vulnerability that has no fix yet does not fail the job. |
| `only-new` | `false` | With `true`, only [what a pull request adds](./configuration.md#only-what-a-change-adds) is reported. It needs `fetch-depth: 2` and no `ref` in `actions/checkout`. It also works [in a merge queue](#check-a-merge-queue). Other events check everything. |
| `allow-partial` | `false` | With `true`, the job also passes when a file or a source could not be read. |
| **Where the report goes** | | |
| `summary` | `true` | Shows the report on the page of the run. |
| `sarif-file` | a new temporary file | The path for the report as SARIF, which code scanning reads. |
| `json-file` | a new temporary file | The path for the report as JSON. |
| `markdown-file` | a new temporary file | The path for the report as Markdown. |
| **Access** | | |
| `github-token` | the token of the job; none on GitHub Enterprise Server, because github.com refuses the tokens of other servers | The token to read public advisories from github.com, which allows more requests with one. It needs no permission. |

A misspelled input, or a value such as `yes` where only `true` and `false` work, stops the job. Otherwise a mistake could let a vulnerability pass.

## Outputs

They are also there when the check fails the job.

| Output | Value |
| --- | --- |
| `result` | `passed`, `failed` because of what was found, or `error` because the check could not finish |
| `findings` | how many vulnerabilities were found; one that is in two files counts twice |
| `own-files` | how many problems were found in the project's own files, such as secrets; empty without the input `also` |
| `failing` | how many of all these count, and so fail the job |
| `exploited` | how many of them attackers use, according to CISA |
| `critical`, `high`, `medium`, `low` | how many have this severity |
| `unknown` | how many nobody has rated yet; they count too, unless `ignore-unfixed` leaves them out |
| `sarif-file`, `json-file`, `markdown-file` | where the reports are |
| `version` | the version of Mendwire |

After an `error`, the numbers can be too low, and what is not known is empty. So look at `result` before you trust a 0. The JSON report has it too. With `allow-partial`, the numbers can be too low after `passed` and `failed` too. Then the job shows a warning that says why.

## Examples

### Show the result in code scanning

The upload has to run after a failed check too, but not after an `error`. That report lacks what could not be checked, and GitHub would close the alerts about it as fixed. For the same reason, leave out `allow-partial` here. `only-new` is not needed: in a pull request, code scanning shows only the alerts in what changed.

```yaml
permissions:
  contents: read
  security-events: write
```

```yaml
      - uses: yezz123/mendwire@v0.2.0
        id: mendwire
      - uses: github/codeql-action/upload-sarif@v4
        if: ${{ !cancelled() && steps.mendwire.outputs.sarif-file && steps.mendwire.outputs.result != 'error' }}
        with:
          sarif_file: ${{ steps.mendwire.outputs.sarif-file }}
```

A private repository needs GitHub Code Security for this, and the permission `actions: read` as well.

An alert stays the same when lines move. For a package, Mendwire writes a fingerprint, and the upload warns that it calculated another one. You can ignore that. For a problem in your own files, the upload makes it from the line. Paths start at the top of the repository, also when `directory` names a folder in it.

### Look for secrets and unsafe settings

With `also`, a pull request that adds a password, an unsafe workflow or a mistake such as an SQL injection fails too. The report says where, and never shows the secret:

```yaml
      - uses: actions/checkout@v7
        with:
          fetch-depth: 2
      - uses: yezz123/mendwire@main
        with:
          only-new: "true"
          also: secrets, workflows, infrastructure, code
```

This needs a runner with Linux and Docker, such as `ubuntu-latest`. It does not work in a job container. [Check a project](./check.md#look-for-secrets-and-unsafe-settings) says what each word finds, and [what a change adds](./configuration.md#only-what-a-change-adds) says what counts as new.

<Note>

The input `also` and the output `own-files` are newer than version 0.2.0. Until the next release, [build Mendwire yourself](./install.md#build-the-newest-version) to use them.

</Note>

### Check a merge queue

A required check also has to run for the queue. There, `only-new` needs the whole history, because a change can have many commits:

```yaml
on: [pull_request, merge_group]
```

```yaml
      - uses: actions/checkout@v7
        with:
          fetch-depth: 0
      - uses: yezz123/mendwire@v0.2.0
        with:
          only-new: "true"
```

### Report without failing the job

`continue-on-error` lets the job go on, and the next steps can use the outputs. This one still fails when nobody knows the result:

```yaml
      - uses: yezz123/mendwire@v0.2.0
        id: mendwire
        continue-on-error: true
      - if: steps.mendwire.outputs.result == 'error'
        run: exit 1
      - if: steps.mendwire.outputs.failing > 0
        env:
          FAILING: ${{ steps.mendwire.outputs.failing }}
        run: echo "::warning::$FAILING problems need your attention"
```

### Check an image

The image is never started. Its files are only copied out:

```yaml
      - run: |
          mkdir "$RUNNER_TEMP/rootfs"
          docker create --name to-check nginx:1.29
          docker export to-check | tar -x -C "$RUNNER_TEMP/rootfs"
          docker rm to-check
      - uses: yezz123/mendwire@v0.2.0
        with:
          rootfs: ${{ runner.temp }}/rootfs
          ignore-unfixed: "true"
```

[Docker](./docker.md) shows how to check an image while it is built.

### Run other commands

`yezz123/mendwire/setup` only installs Mendwire, for a workflow that runs its commands. Its outputs are `version` and `path`, the path of the program:

```yaml
      - uses: yezz123/mendwire/setup@v0.2.0
      - run: mendwire config validate
```

Its only input is `team`. With `"true"`, it also builds the program for [a team of agents](./team.md), with packages from npm. This input is newer than version 0.2.0.

## Good to know

- One use checks the whole repository, also one with many projects. When a job uses the action more than once, give each upload to code scanning its own `category`.
- All paths start at the top of the workspace, whatever `working-directory` says.
- A job container needs `bash`. For `only-new` it also needs `git`, before `actions/checkout` runs.
- A pull request can also change `mendwire.yml`, and accept a vulnerability there. [Code owners](https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/customizing-your-repository/about-code-owners) can protect the file.
- `pull_request` is the right event for forks too, because the action needs no secrets. With `pull_request_target`, `actions/checkout` takes the default branch, such as `main`, and the action does not see the change.
- With `only-new`, a git submodule has no older version to compare with. What it has counts as new, unless the rest of the project had it before.
