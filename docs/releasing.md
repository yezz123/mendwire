# Releases

This page is for the maintainers of Mendwire.

## Make a release

1. Merge everything into `main`, and wait until CI is green.
2. Name the new version in the README, in `docs/action.md` and in `examples`. The next step tells you where an old one is left.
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

To see the files of a release without publishing anything, run `make snapshot`. CI does the same for each pull request, and installs the result with Homebrew, Chocolatey and both scripts.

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
