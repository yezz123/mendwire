# Security

Please do not open an issue for a vulnerability in Mendwire. Report it with [private vulnerability reporting](https://github.com/yezz123/mendwire/security/advisories/new), and say how to reproduce it.

The newest release gets security updates.

[Safety and privacy](docs/safety.md) says what Mendwire trusts and what it does not. These matter most to us:

- code from a checked project that reaches a token that can write
- a result of the `run` job that makes `publish` do something it should refuse
- a leaked secret that shows up in a report, an issue, or a question to a model
- a file, advisory or image that makes a check pass although it should not
