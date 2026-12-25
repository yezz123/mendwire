---
name: testing
description: How to test a change of Mendwire, and which checks to run for it. Use when you write or change a test, fix a bug, or have to decide what to run before you commit.
---

# Testing

## What to run

Run the smallest check while you work, and all that fit before you commit.

| You changed | Run |
| --- | --- |
| one package in Go | `go test ./internal/NAME` |
| any Go code | `make test` and `make lint-go` |
| a parser, or anything else that reads outside data | also `make fuzz FUZZTIME=15s` |
| `internal/fix`, `Dockerfile`, `internal/scanner` | also `make docker test-docker test-fix` |
| `rules`, or how Mendwire starts Opengrep | also `make test-rules` |
| `team`, or what Mendwire tells it | `make test-team` |
| the database of the memory | also `make test-memory` |
| `dashboard`, or the data for it | `make test-dashboard` |
| a workflow, `action.yml` or an example | `make lint-workflows` |
| a script | `make lint-scripts` |
| a Dockerfile | `make lint-docker` |
| files for a release, `packaging` or the install scripts | `make snapshot` |

What they need:

- **Docker** for everything that starts with `make lint`, for `make docker`, `test-docker`, `test-fix`, `test-memory`, `test-rules` and `snapshot`.
- **Bun** for `make test-team`, `test-dashboard`, `test-memory` and `snapshot`.
- **The network** for `make test-docker` and `test-fix`, because they use real package managers.

`make lint` runs all linters, and `make help` lists every target. When something is missing on this computer, say which check you left out.

## How to write a test

1. **A bug:** write the test first, and see it fail for the right reason. Then fix the bug.
2. **Put the case into the table that is there.** Most packages have one table for many cases. A new test function is for a new behavior.
3. **Name the behavior,** such as `TestTheAgentCannotOpenClosedFiles`, and not the function.
4. **Check what a person or another package can see:** the result, the command that would run, the text of the issue. Do not check how the code got there.
5. **Call `t.Parallel()`** unless the test changes something that all tests share, such as a variable of the environment.

Tests use no network and no installed package manager. These stand in for them:

| For | Use |
| --- | --- |
| GitHub | `githubtest.New(t)`, a small GitHub in memory. Its field `Refuse` lets a request fail |
| a repository | `gittest.Repository(t, files)` |
| a program | your own `execx.Runner`, which notes the command and returns an output |
| a model, or another service | `httptest.NewServer`; `provider` in `internal/agent/loop_test.go` is a model with fixed answers |

One test asks the real sources. It is off unless you start it like this:

```bash
MENDWIRE_LIVE=1 go test ./internal/source
```

## Fuzz tests

A new parser needs one, or a place in one that exists. `FuzzParsersDoNotPanic` in `internal/inventory/project_test.go` covers the dependency files. When a run finds an input, Go saves it in `testdata/fuzz` next to the test. To make a normal test of it:

1. **Get the input.** `make fuzz` prints it at the end. For a run on GitHub, it is also in the artifact `failed-inputs` of that run, for 30 days.
2. **See it fail** on your computer. Put the file into the same folder, and run `go test ./internal/NAME -run FuzzNAME`.
3. **Make it smaller** by hand, until only what matters is left.
4. **Add it to the test** with `f.Add`, together with the fix, and delete the file.

The job `fuzz` of CI is not a required check, because it can find something in code that you did not touch. Then open an issue with the input, unless it shows a weakness in Mendwire. Report that [in private](../../../SECURITY.md).

## A real model

Tests never ask a real model. `mendwire models test` does, and it costs money: from a few cents to a dollar for each model. Ask before you run it, and say in the pull request whether anybody did.
