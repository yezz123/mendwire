---
title: "Mendwire in your terminal"
sidebarTitle: "Terminal"
description: "See what Mendwire does and start its commands, with keys and without a browser."
icon: "square-terminal"
---

One screen shows what waits for you, what the agents do and what they cost. You can also start the other commands there:

```bash
mendwire tui
```

![Mendwire in a terminal: what waits for you, open pull requests, cost and tokens of the week, and a team of agents at work. The data is invented.](./terminal/overview-light.webp)

Start it in the folder of your project, or in the folder with your `mendwire.yml`. You do not need it: every command works the same without it.

## The pages

Press the number to open a page, or `tab` for the next one.

| Key | Page | Shows |
| --- | --- | --- |
| `1` | <Icon icon="layout-dashboard" /> Overview | the most important parts of the others |
| `2` | <Icon icon="square-chevron-right" /> Commands | what you can start |
| `3` | <Icon icon="hourglass" /> Blockers | what waits for you |
| `4` | <Icon icon="scale" /> Triage | which vulnerabilities affect your projects, and the secrets, unsafe settings and mistakes in your files |
| `5` | <Icon icon="git-pull-request" /> Pull requests | what is open on GitHub |
| `6` | <Icon icon="play" /> Runs | the commands on this computer, and in [your workflows](./dashboard.md#runs-on-github) |
| `7` | <Icon icon="bot" /> Agents | who works on what, and how far it is |
| `8` | <Icon icon="coins" /> Usage | tokens, and what they cost |
| `9` | <Icon icon="file-text" /> Logs | the messages of the commands |
| `0` | <Icon icon="key-round" /> Access | the keys and programs that Mendwire needs, and whether they are there. It never shows a key |

They show the same as [the dashboard](./dashboard.md#what-it-shows), which is a page in your browser. Runs, agents, usage and logs come from [the journal](./dashboard.md#the-journal). `mendwire tui` asks you before it turns the journal on.

## The keys

| Key | Does |
| --- | --- |
| `↑` `↓` | moves, or reads on |
| `enter` | opens or starts something |
| `esc` | goes back |
| `g` `G` | goes to the first and the last |
| `/` | searches in a list |
| `o` | opens it in your browser: a pull request or a workflow run on GitHub, or the page that explains a problem |
| `r` | asks GitHub again |
| `d` | starts the dashboard, or shows its address and can stop it |
| `x` | stops the command that you started |
| `a` `s` `t` | answers a job that waits for your yes, stops one agent, and tells the lead something, on the page Agents. [Steer the agents](./steer.md) explains it. Newer than version 0.3.0 |
| `v` | shows the output of the last command, on the page Commands |
| `w` | shows only warnings, on the page Logs |
| `t` `p` | changes between cost and tokens, and the period, on the page Usage |
| `?` | shows all keys |
| `q` | leaves |

## Start a command

Open the page Commands with `2`, choose one, and press `enter`. Looking around changes nothing. What changes something or costs money asks you first, and says what it will do.

| Command | Asks first |
| --- | --- |
| <Icon icon="shield-check" /> [Check](./check.md) | no |
| <Icon icon="key-round" /> [Check the files too](./check.md#look-for-secrets-and-unsafe-settings), for secrets, unsafe settings and mistakes in the code | no |
| <Icon icon="list" /> [Show the updates](./fix.md), without making any | no |
| <Icon icon="wrench" /> [Update](./fix.md) | yes, because it changes files |
| <Icon icon="bot" /> [Triage](./agent.md) | yes, because it can cost money and sends code to the model |
| <Icon icon="play" /> [Run](./setup.md) | yes, because it runs the tests of your repositories, and can cost money |
| <Icon icon="send" /> [Publish](./setup.md#3-pull-requests) | yes, because others see it on GitHub |
| <Icon icon="key-round" /> [Create a GitHub App](./setup.md#a-github-app-instead-of-tokens) | yes, because it leads you to GitHub |

It can also write the digest, check your `mendwire.yml` and list the models. These do not ask.

A command does the same here as when you type it, and keeps the limits of your `mendwire.yml`. You cannot change a limit here. When you leave, the command that works stops, and so does the dashboard.

## When it does not start

It needs a terminal. In a script or a workflow it stops with exit code 2, so use [the other commands](./commands.md) there.

Set `NO_COLOR` to leave out the colors. The signs then do not move either.
