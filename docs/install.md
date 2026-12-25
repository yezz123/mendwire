---
title: "Install"
description: "Install, update or remove Mendwire on macOS, Linux and Windows, or use it with Docker."
icon: "download"
---

Pick one way. All of them give you the same program, but only a release has the page of [the dashboard](./dashboard.md) in it. With Docker and Go it is missing.

| You have | Run this |
| --- | --- |
| <Icon icon="apple" /> macOS or Linux with [Homebrew](https://brew.sh) | `brew install yezz123/tap/mendwire` |
| <Icon icon="monitor" /> Windows with [Chocolatey](https://chocolatey.org) | `choco install mendwire` |
| <Icon icon="container" /> Docker | `docker run --rm -v "$PWD:/work:ro" ghcr.io/yezz123/mendwire check` |
| <Icon icon="square-terminal" /> Go | `go install github.com/yezz123/mendwire/cmd/mendwire@latest` |

Then see whether it works:

```bash
mendwire version
```

## Without a package manager

On macOS and Linux:

```bash
curl -fsSL https://mendwire.dev/install.sh | sh
```

On Windows, in PowerShell:

```powershell
irm https://mendwire.dev/install.ps1 | iex
```

Both scripts download the newest release from GitHub, compare its checksum, and copy one file. They need no administrator.

| | macOS and Linux | Windows |
| --- | --- | --- |
| Where the program goes | `~/.local/bin` | `%LOCALAPPDATA%\Programs\mendwire` |
| Your `PATH` | the script tells you when you have to add the folder | the script adds the folder. Restart other windows that are open |

<Tip>

`mendwire.dev` sends you to the scripts on GitHub. You can read them before you run one: [install.sh](https://github.com/yezz123/mendwire/blob/main/install.sh) and [install.ps1](https://github.com/yezz123/mendwire/blob/main/install.ps1).

</Tip>

### Choose a version or a folder

Set these variables before you run a script:

| Variable | What it does |
| --- | --- |
| `MENDWIRE_VERSION` | installs this version, such as `0.2.0`, and not the newest |
| `MENDWIRE_INSTALL_DIR` | puts the program into this folder |
| `MENDWIRE_TEAM` | with `1`, also installs the program for [a team of agents](#with-a-team-of-agents) |
| `MENDWIRE_BASE_URL` | downloads from this address, for example a mirror in your company |

On macOS and Linux, write them before `sh`:

```bash
curl -fsSL https://mendwire.dev/install.sh | MENDWIRE_VERSION=0.2.0 sh
```

In PowerShell, set them first:

```powershell
$env:MENDWIRE_VERSION = '0.2.0'
irm https://mendwire.dev/install.ps1 | iex
```

You can also [download the files](https://github.com/yezz123/mendwire/releases) yourself.

### With a team of agents

[A team of agents](./team.md) needs a second program, `mendwire-team`. With Homebrew, name both, also when you already have Mendwire. Homebrew only trusts what you name:

```bash
brew install yezz123/tap/mendwire yezz123/tap/mendwire-team
```

With the scripts, on macOS and Linux, and in PowerShell:

```bash
curl -fsSL https://mendwire.dev/install.sh | MENDWIRE_TEAM=1 sh
```

```powershell
$env:MENDWIRE_TEAM = '1'
irm https://mendwire.dev/install.ps1 | iex
```

After that, the scripts always update both. This works with releases newer than version 0.2.0.

## Update

| You installed with | Run this |
| --- | --- |
| Homebrew | `brew upgrade mendwire`, and with a team `brew upgrade mendwire mendwire-team` |
| Chocolatey | `choco upgrade mendwire` |
| Docker | `docker pull ghcr.io/yezz123/mendwire` |
| Go, or a script | the same command as before |

## Remove

| You installed with | Run this |
| --- | --- |
| Homebrew | `brew uninstall mendwire`, and before that `brew uninstall mendwire-team` if you have it |
| Chocolatey | `choco uninstall mendwire` |
| Docker | `docker image rm ghcr.io/yezz123/mendwire` |
| `install.sh` | `rm -f ~/.local/bin/mendwire ~/.local/bin/mendwire-team` |
| `install.ps1` | `Remove-Item -Recurse "$env:LOCALAPPDATA\Programs\mendwire"` |

Some optional parts keep files in a folder named `mendwire` in your user's cache folder. `mendwire access create-app` keeps the key of your GitHub App in a folder of the same name in your user's settings folder. Delete the app on GitHub before you delete its key.

## Build the newest version

Some pages say that a part is newer than the last release. To use it today, build Mendwire yourself. You need [Git](https://git-scm.com), [Go](https://go.dev/dl/) and `make`:

```bash
git clone https://github.com/yezz123/mendwire.git
```

```bash
cd mendwire && make build
```

The program is then `bin/mendwire`. The page of the [dashboard](./dashboard.md#open-it) and the program for a [team of agents](./team.md#build-both-yourself) also need [Bun](https://bun.sh).

## Next

[Check your first project](./check.md).
