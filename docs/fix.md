---
title: "Fix a project"
description: "Update vulnerable packages and runtimes with your own package manager."
icon: "wrench"
---

First look at what would change:

```bash
mendwire fix --dry-run
```

Then do it:

```bash
mendwire fix
```

```text
lodash: 4.17.20, needs 4.18.0 or later
  fixed, now 4.18.0: 2 resolved, 0 left, 1 new
```

| Part | What it says |
| --- | --- |
| `2 resolved` | the vulnerabilities that are gone |
| `0 left` | those that the update should have fixed, but did not |
| `1 new` | those that only the new version has. The next `mendwire check` shows them |

After each update, Mendwire scans again to see whether the vulnerability is really gone. It only changes files. It makes no commit, and runs no install scripts of packages.

## Choose what to update

| Command | Updates |
| --- | --- |
| `mendwire fix` | what [counts](./configuration.md#what-counts) against the check |
| `mendwire fix --all` | everything vulnerable, also `low` and `medium` |
| `mendwire fix --package lodash` | only this package or runtime |

## What you need

Mendwire asks the package manager of your project to make the update. So that program has to be on your computer:

| Your project has | You need |
| --- | --- |
| `package-lock.json`, `npm-shrinkwrap.json` | npm |
| `pnpm-lock.yaml` | pnpm |
| `uv.lock` | uv |
| `poetry.lock` | Poetry |
| `pdm.lock` | PDM |
| `go.mod` | Go |
| `Cargo.lock` | Cargo |
| `Gemfile.lock` | Bundler |
| `composer.lock` | Composer |
| `requirements.txt`, version files, Dockerfiles, Compose files | nothing more |

Mendwire can check Yarn, Bun and Pipenv, but not update them yet.

## After the update

1. **Look at the change** with `git diff`.
2. **Run your tests.** On your computer, `mendwire fix` does not run them. When Mendwire [looks after many repositories](./setup.md), it does.
3. **Commit it**, and open a pull request as always.

## When something stays

| Exit code | Means |
| --- | --- |
| `0` | nothing is left to update. A dry run always ends like this |
| `1` | an update did not work. The text above says why |
| `2` | Mendwire could not finish |

Often another package still asks for the old version. Update that one first, or wait for its next release. [Limits](./how-it-works.md#limits) lists what a person has to change by hand.

## Next

- [Check every pull request](./action.md), so that no new vulnerability comes in.
- [Look after many repositories](./setup.md) with tested pull requests.
