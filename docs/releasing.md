# Releases

This page is for the maintainers of Mendwire.

## Make a release

1. Merge everything into `main`, and wait until CI is green.
2. Name the new version in the README, in `docs/action.md` and in `examples`. Take out the notes in `docs` that say "newer than version", because this release has those parts. The next step tells you what is left.
3. Run this in a clean checkout of `main`. It checks all of that, lists the changes and asks before it signs and pushes the tag:

```bash
make release VERSION=0.2.0
```

The [Release workflow](../.github/workflows/release.yml) does the rest:

| Job | Publishes |
| --- | --- |
| `bun` | nothing. It builds the page of [the dashboard](dashboard.md), and `mendwire-team` for [a team of agents](team.md), for the next job |
| `binaries` | both programs for macOS, Linux and Windows with checksums and a signature, on the GitHub releases page |
| `images` | the Docker images, signed |
| `homebrew` | the formulas of both programs, in the repository `yezz123/homebrew-tap` |
| `chocolatey` | the package of Mendwire, after installing it once. Then people at Chocolatey review it |

The install commands always use the newest release, so they need no step.

The page of the release lists every pull request since the last one. For a release with a lot in it, write a short summary for the people who use Mendwire, and put it in place of that list:

```bash
gh release edit v0.2.0 --repo yezz123/mendwire --notes-file notes.md
```

To see the files of a release without publishing anything, run `make snapshot`. It needs Docker and Bun. CI does the same for each pull request, installs the result with Homebrew, Chocolatey and both scripts, opens the dashboard, and lets a team work with a model that is made up.

## Try a version first

A version with a suffix is a pre-release:

```bash
make release VERSION=0.2.0-rc.1
```

It gets files and images under its own name. Homebrew, Chocolatey, the install commands and the image `latest` stay at the last full version. To install it, name it:

```bash
curl -fsSL https://mendwire.dev/install.sh | MENDWIRE_VERSION=0.2.0-rc.1 sh
```

## Set up once

A release also works without these, and leaves out what is missing. `make release` lists what that is before it asks. After you add something later, open the run of that release on GitHub and run the job again.

**Homebrew.** The formulas are in the repository [`yezz123/homebrew-tap`](https://github.com/yezz123/homebrew-tap), because `brew install yezz123/tap/mendwire` looks for exactly that name. Make a [fine-grained token](https://github.com/settings/personal-access-tokens/new?name=Mendwire+Homebrew&description=Updates+the+formula&target_name=yezz123&expires_in=366&contents=write) that can only reach that repository, with write access to **Contents**. It lasts a year. Save it as a secret:

```bash
gh secret set HOMEBREW_TAP_TOKEN --repo yezz123/mendwire
```

**Chocolatey.** Copy the key from your [Chocolatey account](https://community.chocolatey.org/account), and save it as a secret:

```bash
gh secret set CHOCOLATEY_API_KEY --repo yezz123/mendwire
```

People at Chocolatey review the first version by hand, so `choco install mendwire` works some days later. They write to the email address of the account if something has to change.

**Docker.** GitHub keeps a new image private. Open the [settings of the image](https://github.com/users/yezz123/packages/container/mendwire/settings) and change its visibility to public.

**GitHub Marketplace.** GitHub has no API for the first listing. Open the newest [release](https://github.com/yezz123/mendwire/releases), choose **Edit**, tick **Publish this Action to the GitHub Marketplace**, and accept the agreement the first time. Pick the category **Security**, and save. Later releases should appear there by themselves; if one does not, edit it and tick the box again.

**The website.** [Mintlify](https://mintlify.com) makes it from the folder `docs`, again after every change on `main`. All pages but this one and [Architecture](architecture.md) are on it.

1. Create an account with the free plan, and choose this repository. In the [Git settings](https://app.mintlify.com/settings/project/git-settings), turn on that `docs.json` is in a subfolder, and enter `/docs`.
2. Add the domain `mendwire.dev` under [Publishing](https://app.mintlify.com/settings/project/publishing). It shows two `TXT` records. Add them where the DNS of the domain is, and wait until both have a green check.
3. Then add the `A` record that it shows, for the domain itself. HTTPS works some hours later.

`docs.json` also sends `mendwire.dev/install.sh` and `mendwire.dev/install.ps1` to the scripts in this repository. The install commands in the README and in `docs` use these addresses. Try one after you change the domain or `docs.json`:

```bash
curl -fsSL https://mendwire.dev/install.sh | head -n 3
```
