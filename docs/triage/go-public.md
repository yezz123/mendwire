# Go public, once

Homebrew, Chocolatey, the install commands and the GitHub Actions need a public repository. Today's repository also holds things that must stay private: issues and logs that show how projects are vulnerable. Nothing has to be deleted, because the private part keeps its place and only the code moves:

1. Rename this repository to `mendwire-ops`. Its issues, logs and secrets stay in it, and it stays private. Change `tracker.repository` in its `mendwire.yml` to the new name right away.
2. Create a new private repository `yezz123/mendwire`, and push the code without `mendwire.yml`, `docs/triage` and the workflows `mendwire.yml` and `triage.yml`. Decide whether the history goes along: it still contains `docs/triage`.
3. In the new checkout, run the check below until nothing is left.
4. In the settings of the new repository, turn on private vulnerability reporting, and then make it public.
5. In the settings of the package `ghcr.io/yezz123/mendwire`, give the new repository write access, and make the package public.
6. Create the public repository `yezz123/homebrew-tap`, and save the two secrets.
7. Make a pre-release first, then the release.
8. In `mendwire-ops`, replace the code with [the example](../../examples/central), and keep its `mendwire.yml`.

```bash
make public-check
```
