# Contributing

Thank you for helping. Small fixes can go straight into a pull request. For a larger change, open an issue first, so that nobody works for nothing. Report vulnerabilities [in private](SECURITY.md). Everybody here follows the [code of conduct](CODE_OF_CONDUCT.md).

You need Go. Linting, the Docker tests and the tests of the memory and the rules also need Docker, and the [team of agents](team/README.md) and the [dashboard](docs/dashboard.md#change-the-page) need [Bun](https://bun.sh). This lists every command:

```bash
make help
```

`make test`, `make test-team`, `make test-dashboard`, `make test-memory`, `make test-rules`, `make lint` and `make docker test-docker test-fix` run most of what CI runs. CI also installs a test build with Homebrew, Chocolatey and the install scripts.

- [Architecture](docs/architecture.md#the-code) says what each package does, and where to start reading.
- Keep commits small. The first line says what changes, such as `feat(check): read bun.lock`.
- A fix comes with a test that fails without it.
- Tests use no network. They start their own servers instead. Only `MENDWIRE_LIVE=1 go test ./internal/source` asks the real services.
- Code that reads other people's data, such as lockfiles and feeds, expects anything. Limit its size, and add a fuzz test for a new parser. When a fuzz test fails, `make fuzz` prints the input, and CI keeps it for 30 days. [The guide for tests](.agents/skills/testing/SKILL.md#fuzz-tests) says how to turn it into a normal test.
- A new lockfile needs a parser in `internal/inventory`, a command in `internal/fix/tools.go`, and its place in [the table](docs/what-it-checks.md). Add its name to `TestDependencyFilesAreKnownEverywhere` as well. The tests then say which lists of names miss it.
- A rule for [mistakes in code](docs/what-it-checks.md#mistakes-in-your-own-code) is in `rules/mendwire`. Add code to `rules/testdata` that it has to find, after a comment with `ruleid:` and its name, and code that it must not find, after `ok:`. `make test-rules` compares both. Copy no rules from other projects: many of their licenses do not allow it.
- When an option or a command changes, change its page in `docs` too. The pages are also a website, so a test reads them: links start with `./`, and a new page needs a place in `docs/docs.json`. When a part is not in a release yet, say so with "newer than version" and the number of the last release.
- A change of the dashboard or of what a command prints has to work for everybody. [Accessibility](ACCESSIBILITY.md#when-you-change-something) says how to check that.
- You work with a coding agent? It finds the rules in [AGENTS.md](AGENTS.md), and guides for single tasks in `.agents/skills`. You are still the author: read and test what it wrote.
