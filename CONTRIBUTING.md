# Contributing

Thank you for helping. Small fixes can go straight into a pull request. For a larger change, open an issue first, so that nobody works for nothing. Report vulnerabilities [in private](SECURITY.md).

You need Go. Linting and the Docker tests also need Docker. This lists every command:

```bash
make help
```

`make test`, `make lint` and `make docker test-docker test-fix` run most of what CI runs. CI also installs a test build with Homebrew, Chocolatey and the install scripts.

- [Architecture](docs/architecture.md#the-code) says what each package does.
- Keep commits small. The first line says what changes, such as `feat(check): read bun.lock`.
- A fix comes with a test that fails without it.
- Tests use no network. They start their own servers instead.
- Code that reads other people's data, such as lockfiles and feeds, expects anything. Limit its size, and add a fuzz test for a new parser.
- When an option or a command changes, change its page in `docs` too.
