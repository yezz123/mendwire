---
title: "Let other agents ask Mendwire"
sidebarTitle: "Other coding agents"
description: "Claude Code, Codex, Cursor and others can ask whether a package is safe before they add it, and what is new after they changed your project."
icon: "plug"
---

You may already work with a coding agent, such as Claude Code, Codex, Cursor or GitHub Copilot. It can ask Mendwire while it works: is this version vulnerable, and did my change bring something in? So a known vulnerability is found before you see the change, and not in the pull request.

This costs nothing. Mendwire only reads here, and starts no AI model.

<Note>

This is newer than version 0.3.0. Until the next release, [build Mendwire yourself](./install.md#build-the-newest-version) to use it.

</Note>

## Turn it on

Install [Mendwire](./install.md) first. The other agent then starts `mendwire mcp` by itself, and stops it at the end.

| Agent | What to do |
| --- | --- |
| Claude Code | In your project, run `claude mcp add mendwire -- mendwire mcp`. For all your projects, add `--scope user` before `mendwire --` |
| Codex | Run `codex mcp add mendwire -- mendwire mcp`. It is then there in all projects |
| Copilot CLI | Run `copilot mcp add mendwire -- mendwire mcp`. It is then there in all projects |
| Cursor | Save the first file below as `.cursor/mcp.json` in your project |
| VS Code | Save the second file below as `.vscode/mcp.json` in your project |

For Cursor:

```json
{
  "mcpServers": {
    "mendwire": { "command": "mendwire", "args": ["mcp", "${workspaceFolder}"] }
  }
}
```

For VS Code:

```json
{
  "servers": {
    "mendwire": { "type": "stdio", "command": "mendwire", "args": ["mcp", "${workspaceFolder}"] }
  }
}
```

Every other agent that knows the Model Context Protocol (MCP) can use it too. Its settings need the command `mendwire`, with `mcp` and the folder of your project behind it.

**Try it:** ask your agent "Does Mendwire know a vulnerability in lodash 4.17.20?" It should name some, and a newer version without any.

Your agent decides itself when it asks. To make sure, write a sentence into the file with its instructions, such as `AGENTS.md` or `CLAUDE.md`:

```text
Before you add or update a package, ask Mendwire about the exact version. After you changed dependencies, ask it what is new.
```

## What it can ask

| Question | Answer |
| --- | --- |
| `check_package` | the known vulnerabilities of one version of a package, and the nearest version without any |
| `check_project` | what is vulnerable in a folder, and was not before the work left the main branch. Changes without a commit count too. With `everything`, all that is known |
| `explain_finding` | what one vulnerability is about, where the project has it, and what [`mendwire triage`](./agent.md) said about it before |
| `plan_update` | which updates would help, in which files, and what has no fix yet. It changes nothing |

Each answer says whether it is `complete`. It is not when a file or a source could not be read, or when a package has no exact version, so that nobody could check it. The answer names what is missing. `check_project` only does this for files that changed since the main branch, unless the agent asks for `everything`.

- **It knows packages and runtimes.** It does not look for secrets, unsafe workflows or mistakes in your code. [`mendwire check --also`](./check.md) does.
- **It does not know whether a package is honest.** No known vulnerability can also mean that the package is new, or that its name has a typing mistake.
- **Your [`mendwire.yml`](./configuration.md) counts here too,** such as `ignore`, `private_packages` and `fail_on`. An answer says how many vulnerabilities the file accepts.
- **It does not ask whether a vulnerability affects you.** That needs an AI model and costs money, so a person starts it with `mendwire triage`. Mendwire finds its earlier answers in [the journal](./dashboard.md#the-journal), when that is on, for the same folder and the same version.
- **To make the updates,** the other agent can run `mendwire fix`, if you let it run commands.

## What it may see

Your agent may read a text that tries to trick it, such as the page of a package. So Mendwire keeps to fixed limits, whatever the agent asks:

- **Only your project.** Mendwire opens the folder in which it was started, and what is below it. To allow others, name them: `mendwire mcp ~/shop ~/blog`. It does not start in your home folder, unless you name that. A link that leads out of the folder is not followed. Only Git and the search in the journal [read more than that](./safety.md#what-other-agents-may-ask).
- **It changes nothing.** No question can write a file, run code of the project, or start an AI model or another tool. For `check_project`, it asks Git for the older files, and puts them in a temporary folder.
- **Texts of strangers are marked.** The summary of a vulnerability comes from whoever wrote it. It has its own field, and the other agent is told not to follow what it says. That helps, but no model keeps to it every time.
- **Known kinds of keys are hidden** in all answers.

The names and versions of packages go to [the same services](./safety.md#what-leaves-your-computer) as with `mendwire check`. The answers go to your agent, and so to the company that runs its model.

## When it does not work

| What you see | What to do |
| --- | --- |
| The agent cannot start `mendwire` | Write the full path in its settings. `which mendwire` shows it, and on Windows `where mendwire` |
| `name the folders` | The agent was started in your home folder. Start it in the project, or write the folder behind `mcp` |
| `a person has to allow a folder` | The agent asked about a folder that is not open. Write it behind `mcp` as well |
| `this folder was replaced` | The folder was deleted and made again, for example with a new clone. Start the agent again |
| `NOT CHECKED` | There is no lockfile that Mendwire [can read](./what-it-checks.md), or `mendwire.yml` turns something off |
| `could not be compared with the main branch` | The folder is no Git repository, or it has no branch `main` or `master`. The answer then has everything |

`mendwire mcp` in a terminal waits for questions, and prints nothing. Press `Ctrl+C` to stop it.
