# Releases

## Make a release

1. Merge everything into `main`, and wait until CI is green.
2. Name the new version in the README and in `examples`. The next step tells you where an old one is left.
3. Run this in a clean checkout of `main`. It checks all of that, lists the changes and asks before it signs and pushes the tag:

```bash
make release VERSION=0.2.0
```

The [Release workflow](../.github/workflows/release.yml) does the rest:

| Job | Publishes |
| --- | --- |
| `binaries` | files for macOS, Linux and Windows with checksums and a signature, on the GitHub releases page |
| `images` | the Docker images, signed |
| `homebrew` | the formula, in the repository `yezz123/homebrew-tap` |
| `chocolatey` | the package, after installing it once. Then people at Chocolatey review it |

The install commands always use the newest release, so they need no step.

To see the files of a release without publishing anything, run `make snapshot`. CI does the same for each pull request, and installs the result in every way on Linux, macOS and Windows.

## Try a version first

A version with a suffix is a pre-release:

```bash
make release VERSION=0.2.0-rc.1
```

It gets files and images under its own name. Homebrew, Chocolatey, the install commands and the image `latest` stay at the last full version. To install it, name it:

```bash
curl -fsSL https://raw.githubusercontent.com/yezz123/mendwire/main/install.sh | MENDWIRE_VERSION=0.2.0-rc.1 sh
```

## Secrets

Without these two, a release still works. The job then says what was left out.

| Secret | What it is |
| --- | --- |
| `HOMEBREW_TAP_TOKEN` | a [fine-grained token](https://github.com/settings/personal-access-tokens/new?name=Mendwire+Homebrew&description=Updates+the+formula&expires_in=90&contents=write) for `yezz123/homebrew-tap` alone, with write access to **Contents** |
| `CHOCOLATEY_API_KEY` | the key from your [Chocolatey account](https://community.chocolatey.org/account) |

```bash
gh secret set HOMEBREW_TAP_TOKEN --repo yezz123/mendwire
```

```bash
gh secret set CHOCOLATEY_API_KEY --repo yezz123/mendwire
```

## Go public, once

Homebrew, Chocolatey, the install commands and the GitHub Actions need a public repository. Today's repository also holds things that must stay private: issues and logs that show how projects are vulnerable. Nothing has to be deleted, because the private part keeps its place and only the code moves:

1. Rename this repository to `mendwire-ops`. Its issues, logs and secrets stay in it, and it stays private. Change `tracker.repository` in its `mendwire.yml` to the new name right away.
2. Create a new private repository `yezz123/mendwire`, and push the code without `mendwire.yml`, `docs/triage` and the workflows `mendwire.yml` and `triage.yml`. Decide whether the history goes along: it still contains `docs/triage`.
3. In the new checkout, run the check below until nothing is left.
4. In the settings of the new repository, turn on private vulnerability reporting, and then make it public.
5. In the settings of the package `ghcr.io/yezz123/mendwire`, give the new repository write access, and make the package public.
6. Create the public repository `yezz123/homebrew-tap`, and save the two secrets.
7. Make a pre-release first, then the release.
8. In `mendwire-ops`, replace the code with [the example](../examples/central), and keep its `mendwire.yml`.

```bash
make public-check
```
