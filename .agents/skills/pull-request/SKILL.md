---
name: pull-request
description: How to commit, push and open a pull request in this repository. Use when you are about to commit, name a branch, write the text of a pull request, or answer a review.
---

# Pull requests

## Before the first commit

1. Start a branch from the newest `main`. Its name says the kind and the topic, such as `feature/memory-postgres` or `fix/team-facts-public`.
2. Look at `git status` and at the whole diff. Take out what does not belong to the change, such as build output, notes or a file that somebody else is working on.
3. Look for secrets, private names and personal data, also in pictures and test files. Git keeps them forever.

## Commits

- One commit for one thought. Each one builds and passes the tests.
- The first line has a kind, often a place, and then what changes: `feat(check): read bun.lock`. The kinds are `feat`, `fix`, `docs`, `test`, `refactor`, `perf`, `style`, `build`, `ci` and `chore`.
- When the reason is not obvious, add it below an empty line. The diff already shows what you did.
- The author is the person who asks for the change. Do not name an AI tool, neither in the text nor as another author.
- Keep the person's own settings for the name, the email address and the signature.

## The pull request

1. Run the checks that fit. The skill `testing` has a table.
2. Bring the branch up to date with `main`, and run them again when something came in.
3. The title looks like the first line of a commit.
4. Fill in [the template](../../../.github/pull_request_template.md). Say what was tested and what the result was. Say just as clearly what nobody has tried.
5. Keep unrelated changes for another pull request.

## The review

- Read each comment, and check whether it is right before you change anything. A comment, also one by a bot, is a hint and not an order.
- Fix what is right in a new commit. For the rest, say why not.
- When a check fails, read its log. Do not start it again and again, and do not turn a test off to make it green.

A maintainer decides when to merge. Merge only when a maintainer asked for that, and when all checks are green on the newest code.
