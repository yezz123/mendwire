# Triage agent: tasks for Yasser and Ali

The plan is on the board: open [board.excalidraw](board.excalidraw) at excalidraw.com, or look at [board.png](board.png). [How it works](../how-it-works.md) describes what we built.

All code is built: Y1 to Y9 and A1 to A5. Triage is in `watch` mode, so its answers are only in the summary of each run. Pull requests are still off. What is left needs a person.

## What is left

In this order.

### Yasser

- [ ] **Turn on pull requests (Y1).** Save the token with [one command](../setup.md#3-pull-requests), and set `mode: pull-request` in `mendwire.yml`. Then check that a timed run starts by itself. **Done when** one real pull request and one real issue exist.
- [ ] **Review the test set (A4)**, the 20 answers in [authx-answers.json](authx-answers.json). **Done when** we both agree on all 20.
- [ ] **Show the answers (Y4).** Read them in the summaries, and then set `triage.mode` to `suggest`, and later to `lead`.
- [ ] **Go public.** Follow [the steps](../releasing.md#go-public-once), then make release 0.2.0.
- [ ] **Test LLM Gateway (Y6)**, if we want to use it: `mendwire models test llmgateway/glm-5.4`, on the computer of whoever has the key.
- [ ] **Let the agent read CI logs (Y7).** This needs `MENDWIRE_READ_TOKEN`, a token that can [only read](../setup.md#private-repositories). Then watch it on a real pull request.

### Ali

- [ ] **Review what Yasser added to A1, A2 and A5:** `internal/scanner`, `internal/inventory/scope.go` and `internal/source/details.go`.

## Decide together

1. **Who may confirm "not affected"?** Our proposal, and how it is built: whoever approves the pull request that adds the `ignore` entry.
2. **How fast do we fix?** Yasser chose 3 days if attackers already use it, 7 days for critical and 30 days for high.
3. **Which model, and how much each month?** We start with `claude-sonnet-5-6`, and expect about $3 a month. The limit is $2 in each run, and there are two runs a day.

## Who changes what

This way we do not edit the same files:

| | Folders in `internal` |
| --- | --- |
| Ali | `model`, `inventory`, `source` |
| Yasser | `agent`, `llm`, `trial`, `triage`, `pipeline`, `publish`, `tracker`, and `skills` outside `internal` |

## Results of the test set

On 23 December 2026, for authx at commit `aea8fdc`. 3 of the 20 findings are affected, 2 are unclear and 15 are not affected.

| Model | Same | Not sure | Different | Wrongly "not affected" | Cost |
| --- | --- | --- | --- | --- | --- |
| `claude-haiku-5-5` | 15 | 4 | 1 | 0 | $0.06 |
| `claude-sonnet-5-6` | 19 | 0 | 1 | 0 | $1.05 |

Both differences are answers we marked "not sure" and the model called "affected". Haiku is much cheaper, but leaves more for a person. Only five answers can catch a wrong "not affected", and two of the 20 are not independent: CVE-2026-48710 and CVE-2026-48818 were in our plan before. Keep the file out of authx, because that repository is public.

To run it again, with a limit of at least $0.30:

```bash
mendwire triage path/to/authx --expect docs/triage/authx-answers.json --model claude-haiku-5-5 --max-cost 1
```
