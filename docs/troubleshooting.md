---
title: "Problems and answers"
description: "What a message means, and what you can do about it."
icon: "life-buoy"
---

## Install

### The command `mendwire` is not found

Your terminal does not know the folder with the program. Open a new terminal first. If that does not help and you used `install.sh`, add its folder to your `PATH`. For zsh, the terminal of macOS:

```bash
echo 'export PATH="$HOME/.local/bin:$PATH"' >> ~/.zshrc
```

For bash, write `~/.bashrc` in place of `~/.zshrc`. Then open a new terminal.

### The command does not exist

`unknown command` means that your version is older than the page you read. `mendwire version` shows yours. [Update it](./install.md#update), or [build the newest one](./install.md#build-the-newest-version).

## Check

### Dependencies are not locked

There is no lockfile, so nobody knows the exact versions. Let your package manager make one, and commit it. For npm:

```bash
npm install --package-lock-only
```

### The check is incomplete, or exit code 2

Mendwire could not read a file or reach a source. The text says which. Look at your network, and try again. To pass anyway, add `--allow-partial`. Then a vulnerability can be missing in the report.

### GitHub refuses more requests

Without a login, GitHub answers only a few requests an hour. A token gives you more, and it needs no permission. With the [`gh`](https://cli.github.com) command:

```bash
GITHUB_TOKEN=$(gh auth token) mendwire check
```

### A finding does not matter to me

[Accept it](./check.md#accept-a-vulnerability) in `mendwire.yml`, with a reason. If you are not sure, [ask an agent](./agent.md).

### The build of my image stays green

Docker repeats a step only when your image changes, but new vulnerabilities appear every day. [Run the check every time](./docker.md#the-build-cache-hides-new-vulnerabilities).

## Fix

### A package manager is not installed

Mendwire needs [the package manager of your project](./fix.md#what-you-need). Install it, and try again.

### Mendwire cannot update this file

It can check this kind of file, but not change it. [What it checks](./what-it-checks.md) has the list. Update the package by hand, and check again.

### The vulnerability is still there

Another package often asks for the old version. Look which one it is, for example with `npm ls lodash`, and update that one first.

## Many repositories

### There are no pull requests

Look at these, one after the other:

1. `mode` is `pull-request` in `mendwire.yml`.
2. The secret `MENDWIRE_WRITE_TOKEN` [is there](./setup.md#3-pull-requests), and has not run out.
3. The token may write to this repository.
4. The summary of the last run says why an update was left out.

On your computer, `mendwire access` shows what is missing.

### `run` does not start because of a token

`run` executes the code of your projects, so it refuses to start when `MENDWIRE_WRITE_TOKEN` is set. Give that token only to `publish`.

### A mistake in `mendwire.yml`

This lists every mistake:

```bash
mendwire config validate
```

## The dashboard

### The page is empty

Mendwire starts to write its [journal](./dashboard.md#the-journal) when you open the dashboard for the first time. Run a command such as `mendwire check` now, and it appears. What an agent did in a workflow on GitHub is there when [the workflow keeps its journal](./dashboard.md#runs-on-github).

## Questions

### Does Mendwire merge anything?

No. It opens pull requests, and a person merges them.

### Does it cost anything?

Mendwire is free, with the [MIT license](https://github.com/yezz123/mendwire/blob/main/LICENSE). You pay only when you turn on the agent, and you pay the company that runs your model. You [set the limit](./agent.md#what-it-may-cost).

### Does it send my code somewhere?

Not without the agent. It sends the names and versions of your packages to look them up. With the agent, your model gets the files that it reads. [Safety and privacy](./safety.md#what-leaves-your-computer) has the whole list.

### Which AI models can I use?

Many. Those of Anthropic, everything on [LLM Gateway](https://llmgateway.io), and any service or local program that understands OpenAI's chat format and tools. [Choose a model](./agent.md#choose-a-model) shows how.

## Still stuck?

[Open an issue](https://github.com/yezz123/mendwire/issues/new/choose). Say what you did, what you saw, and what `mendwire version` prints. Leave out passwords, and the names of private projects.

Did you find a security hole in Mendwire itself? Please [report it in private](https://github.com/yezz123/mendwire/security/advisories/new).
