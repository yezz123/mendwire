## Mendwire run

Repositories checked: 6. Time: 1m23s. Mode: pull-request.

| Repository | Critical | High | Medium | Low | Unknown | Needs action | New updates |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| acme/gone | could not be checked | | | | | | |
| acme/web | 1 | 7 | 0 | 0 | 0 | 8 | 5 |
| acme/api | 0 | 1 | 1 | 1 | 1 | 3 | 0 |
| acme/incomplete | 0 | 1 | 0 | 0 | 0 | 1 | 0 |
| acme/waiting | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| acme/clean | 0 | 0 | 0 | 0 | 0 | 0 | 0 |

The agent cost $1.05.

### acme/gone

- **Problem:** clone https://github.com/acme/gone: git: exit status 128

### acme/web

- **Not added:** epss: 404 Not Found

| Update | To | Result | Tests |
| --- | --- | --- | --- |
| `plain` | `2.0.0` | fixed | passed |
| `adapted` | `2.0.0` | fixed, with changes by the agent | passed |
| `unsolved` | `2.0.0` | partial. The agent's last attempt failed: the model is overloaded | failed |
| `untested` | `2.0.0` | fixed | failed, also without the update |
| `stuck` | `1.0.0` | failed: still vulnerable: 1.0.0 | skipped |
| `open` | `2.0.0` | a pull request is open | |
| `avoided` | `workaround for CVE-avoided` | temporary workaround | passed |

2 more updates wait for a later run.

Needs action, without an update in this run:

- critical [CVE-no-update](https://osv.dev/CVE-no-update) in `no-update@1.0.0`

### acme/api

- **Problem:** zizmor could not run: exit status 1
- **Triage:** the agent ran out of time

In the project's own files:

| Severity | Problem | Where |
| --- | --- | --- |
| critical | gitleaks/private-key: looks like a secret: private key | [deploy.sh:3](https://github.com/acme/api/blob/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/deploy.sh#L3) |

| Priority | Vulnerability | Affects the project | Why |
| --- | --- | --- | --- |
| low | [CVE-asked](https://osv.dev/CVE-asked) in `asked` | no, not confirmed | Nothing calls it. |

2 more vulnerabilities have no answer yet, so their official rating counts.

Needs action, without an update in this run:

- low [CVE-urgent](https://osv.dev/CVE-urgent) in `urgent@1.0.0`, fixed in `2.0.0` ([urgent](https://zw.test/1))
- high [CVE-no-update](https://osv.dev/CVE-no-update) in `no-update@1.0.0`
- unknown [CVE-unrated](https://osv.dev/CVE-unrated) in `unrated@1.0.0`, fixed in `2.0.0`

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

3 more vulnerabilities have no answer yet, so their official rating counts.
