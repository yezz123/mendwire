package gitx

import (
	"context"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
)

// diff compares the checkout with the commit, including new files.
func (r *Repo) diff(ctx context.Context, options ...string) (string, error) {
	if _, err := r.git(ctx, "add", "--all", "--intent-to-add"); err != nil {
		return "", err
	}
	return r.git(ctx, slices.Concat([]string{"diff"}, options, []string{"HEAD"})...)
}

// Changed lists the files that differ from the commit, including new ones.
func (r *Repo) Changed(ctx context.Context) ([]string, error) {
	output, err := r.diff(ctx, "--name-only", "-z", "--no-renames")
	if err != nil {
		return nil, err
	}
	return strings.FieldsFunc(output, func(c rune) bool { return c == 0 }), nil
}

// patchOptions make a patch complete and the same on every machine.
var patchOptions = []string{"--binary", "--full-index", "--no-color", "--no-ext-diff", "--no-textconv", "--no-renames"}

// WritePatch saves every change as a patch. Git writes the file itself, because
// a patch can be large.
func (r *Repo) WritePatch(ctx context.Context, path string) error {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	_, err = r.diff(ctx, slices.Concat(patchOptions, []string{"--output=" + absolute})...)
	return err
}

// ModeChanges lists what a commit through GitHub's API cannot hold: files that
// become executable, links and submodules.
func (r *Repo) ModeChanges(ctx context.Context) ([]string, error) {
	output, err := r.diff(ctx, "--raw", "-z", "--no-renames", "--abbrev=40")
	if err != nil {
		return nil, err
	}
	var changed []string
	fields := strings.Split(output, "\x00")
	for i := 0; i+1 < len(fields); i += 2 {
		modes := strings.Fields(strings.TrimPrefix(fields[i], ":"))
		if len(modes) < 5 {
			return nil, fmt.Errorf("git diff: cannot read %q", fields[i])
		}
		from, to := modes[0], modes[1]
		if to != "000000" && to != "100644" && from != to || to == "120000" || to == "160000" {
			changed = append(changed, fields[i+1])
		}
	}
	return changed, nil
}
