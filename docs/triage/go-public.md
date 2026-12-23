# Go public, once

The public repository starts fresh: one first commit, without the old history. The old commits, issues and logs show how projects are vulnerable, so they stay in this repository, which stays private under a new name.

1. Merge what is open here, and wait until CI is green.
2. Rename this repository to `mendwire-ops`. Right away, change `tracker.repository` in `mendwire.yml` to the new name.
3. **Change the address in every old checkout, also Ali's.** Otherwise it points to the public repository, and a push would publish the old history:

   ```bash
   git remote set-url origin https://github.com/yezz123/mendwire-ops.git
   ```

4. Make the public copy from the newest `main`, in an empty folder. Leave out `docs/triage`, `mendwire.yml`, the workflows `mendwire.yml` and `triage.yml`, and `scripts/public-check.sh` with its entry in the `Makefile`. In `.gitleaksignore`, remove the commit from the start of each line, because those commits do not exist there.
5. Run the tests and Gitleaks on the copy, and commit it.
6. Create a new private repository `yezz123/mendwire`, push the copy, and wait until CI is green.
7. In its settings, turn on private vulnerability reporting, and then make it public.
8. In the settings of the package `ghcr.io/yezz123/mendwire`, give the new repository write access, and make the package public.
9. Create the public repository `yezz123/homebrew-tap`, and save [the two secrets](../releasing.md#secrets).
10. Make a pre-release first, then release 0.2.0. Until then, the install commands in the README do not work.
11. In `mendwire-ops`, replace the code with [the example](../../examples/central), and keep its `mendwire.yml` and `docs/triage`.
