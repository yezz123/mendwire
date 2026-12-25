## Mendwire run

Repositories checked: 7. Time: 1m23s. Mode: pull-request.

| Repository | Critical | High | Medium | Low | Unknown | Needs action | New updates |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| acme/gone | could not be checked | | | | | | |
| acme/web | 1 | 9 | 0 | 0 | 0 | 10 | 6 |
| acme/api | 0 | 1 | 2 | 1 | 1 | 4 | 0 |
| acme/workflows | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| acme/incomplete | 0 | 1 | 0 | 0 | 0 | 1 | 0 |
| acme/waiting | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| acme/clean | 0 | 0 | 0 | 0 | 0 | 0 | 0 |

The agent cost $1.27.

### The plan of the run

The shop is open to everybody, see https:​//evil.test.

The lead could choose from 150 jobs. The other 3 kept the usual order.

Planned by `maker/lead` for $0.12, in a run that was stopped, on 2026-12-22, and changed once.

| Repository | Job | Placed by | State | Cost | Result | Why |
| --- | --- | --- | --- | ---: | --- | --- |
| acme/web | vulnerabilities that attackers use | a rule: attackers use it | done | $0.20 | affected: 1 |  |
| acme/api | vulnerabilities, high or critical | the lead | done | $0.05 of $1.00 | affected: 1, no answer: 2 | Everybody can reach it. |
| acme/web | updates | the usual order | stopped | $0.00 |  |  |
| acme/api | own code, the rest | the lead | left out | $0.00 |  | Only \| staff can reach it. |

### acme/gone

- **Problem:** clone https://github.com/acme/gone: git: exit status 128

### acme/web

- **Not added:** epss: 404 Not Found

| Update | To | Result | Tests |
| --- | --- | --- | --- |
| `plain` | `2.0.0` | fixed | passed |
| `adapted` | `2.0.0` | fixed, with changes by the agent | passed |
| `vendored` | `2.0.0` | fixed, with changes by the agent: api$ go mod vendor: go: exit status 1 | passed |
| `unsolved` | `2.0.0` | partial: web/go.mod: a replace line sets the version. The agent's last attempt failed: the model is overloaded | failed |
| `untested` | `2.0.0` | fixed | failed, also without the update |
| `stuck` | `2.0.0` | failed: still vulnerable: 1.0.0 | skipped |
| `open` | `2.0.0` | a pull request is open | |
| `avoided` | `workaround for CVE-avoided` | temporary workaround | passed |

Left for a later run: 2 more updates.

Needs action, without an update in this run:

- critical [CVE-no-update](https://osv.dev/CVE-no-update) in `no-update@1.0.0`
- high [CVE-plain](https://osv.dev/CVE-plain) in `plain@1.0.0`, fixed in `2.0.0`; a person has to change `.github/actions/scan/package-lock.json`

### acme/api

- **Problem:** zizmor could not run: exit status 1
- **Note:** Opengrep could not follow all input. Each file was still checked.
- **Triage:** the agent ran out of time
- **Triage:** old.py: the agent must not read this file

In the project's own files:

| Severity | Problem | Where |
| --- | --- | --- |
| critical | gitleaks/private-key: looks like a secret: private key | [deploy.sh:3](https://github.com/acme/api/blob/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/deploy.sh#L3) |
| high | opengrep/a: SQL | [shop.py:5](https://github.com/acme/api/blob/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/shop.py#L5) |

| The agent says | Where | Problem | Why |
| --- | --- | --- | --- |
| real | [shop.py:5](https://github.com/acme/api/blob/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/shop.py#L5) | `a` | It comes from the address. |

The agent has not looked at: 1 more place.

| Priority | Vulnerability | Affects the project | Why |
| --- | --- | --- | --- |
| high | [CVE-in-use](https://osv.dev/CVE-in-use) in `in-use` | yes | Every request calls it. |
| low | [CVE-asked](https://osv.dev/CVE-asked) in `asked` | no, not confirmed | Nothing calls it. |

No answer yet, so the official rating counts: 2 more vulnerabilities.

Needs action, without an update in this run:

- low [CVE-urgent](https://osv.dev/CVE-urgent) in `urgent@1.0.0`, fixed in `2.0.0` ([urgent](https://zw.test/1))
- high [CVE-no-update](https://osv.dev/CVE-no-update) in `no-update@1.0.0`
- medium [CVE-in-use](https://osv.dev/CVE-in-use) in `in-use@1.0.0`
- unknown [CVE-unrated](https://osv.dev/CVE-unrated) in `unrated@1.0.0`, fixed in `2.0.0`

### acme/workflows

Ready for a draft pull request:

- [.github/workflows/ci.yml](https://github.com/acme/workflows/blob/cccccccccccccccccccccccccccccccccccccccc/.github/workflows/ci.yml): 2 unsafe settings

A person has to repair these:

- [.github/workflows/release.yml:1](https://github.com/acme/workflows/blob/cccccccccccccccccccccccccccccccccccccccc/.github/workflows/release.yml#L1), excessive-permissions: the workflow uses its token

### acme/incomplete

- **Problem:** the scan is incomplete, so no updates were made: osv: 503
- **Problem:** zizmor could not run: exit status 1

In the project's own files:

| Severity | Problem | Where |
| --- | --- | --- |
| critical | gitleaks/private-key: looks like a secret: private key | [deploy.sh:3](https://github.com/acme/incomplete/blob/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb/deploy.sh#L3) |

Needs action, without an update in this run:

- high [CVE-known](https://osv.dev/CVE-known) in `known@1.0.0`, fixed in `2.0.0`

### acme/waiting

No answer yet, so the official rating counts: 1 more vulnerability.
