package gitx

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/yezz123/mendwire/internal/execx"
)

// diff compares the checkout with the commit, including new files.
func (r *Repo) diff(ctx context.Context, options ...string) (string, error) {
	if _, err := r.git(ctx, "add", "--all", "--intent-to-add"); err != nil {
		return "", err
	}
	return r.git(ctx, slices.Concat([]string{"diff"}, options, []string{r.start()})...)
}

// Changed lists the files that differ from the commit, including new ones.
func (r *Repo) Changed(ctx context.Context) ([]string, error) {
	output, err := r.diff(ctx, "--name-only", "-z", "--no-renames")
	if err != nil {
		return nil, err
	}
	return strings.FieldsFunc(output, func(c rune) bool { return c == 0 }), nil
}

// Added lists the new files.
func (r *Repo) Added(ctx context.Context) ([]string, error) {
	output, err := r.diff(ctx, "--name-only", "-z", "--no-renames", "--diff-filter=A")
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
// become executable, links and submodules, also when one becomes a file.
func (r *Repo) ModeChanges(ctx context.Context) ([]string, error) {
	output, err := r.diff(ctx, rawOptions...)
	if err != nil {
		return nil, err
	}
	changes, err := readRaw(output)
	isSpecial := func(mode string) bool { return mode == "120000" || mode == "160000" } // a link or a submodule
	var names []string
	for _, c := range changes {
		if c.to != gone && (isSpecial(c.from) || isSpecial(c.to) || c.to != "100644" && c.from != c.to) {
			names = append(names, c.name)
		}
	}
	return names, err
}

// Contents returns the changed files as git stores them, and which ones are
// gone. In the checkout, the project's attributes can ask for other line ends.
func (r *Repo) Contents(ctx context.Context, limit int) (contents map[string][]byte, deleted []string, err error) {
	if _, err := r.git(ctx, "add", "--all"); err != nil {
		return nil, nil, err
	}
	output, err := r.git(ctx, slices.Concat([]string{"diff", "--cached"}, rawOptions, []string{r.start()})...)
	if err != nil {
		return nil, nil, err
	}
	changes, err := readRaw(output)
	if err != nil {
		return nil, nil, err
	}
	var names, objects []string
	for _, c := range changes {
		if c.to == gone {
			deleted = append(deleted, c.name)
			continue
		}
		names, objects = append(names, c.name), append(objects, c.object)
	}
	stored, err := r.read(ctx, objects, limit)
	if err != nil {
		return nil, nil, err
	}
	contents = map[string][]byte{}
	for i, name := range names {
		contents[name] = stored[i]
	}
	return contents, deleted, nil
}

// errMissing means that git does not have an object.
var errMissing = errors.New("it is not there")

// read returns what git stores as some objects. It looks at the sizes first,
// because a small patch can make a huge file.
func (r *Repo) read(ctx context.Context, objects []string, limit int) ([][]byte, error) {
	if len(objects) == 0 {
		return nil, nil
	}
	sizes, err := r.catFile(ctx, "--batch-check=%(objectsize)", objects)
	if err != nil {
		return nil, err
	}
	total := 0
	for line := range strings.Lines(sizes) {
		line = strings.TrimSuffix(line, "\n")
		if strings.HasSuffix(line, " missing") {
			return nil, errMissing
		}
		size, err := strconv.Atoi(line)
		if err != nil {
			return nil, fmt.Errorf("git cat-file: %w", err)
		}
		if total += size; total > limit {
			return nil, fmt.Errorf("the change is larger than %d MB", limit>>20)
		}
	}

	rest, err := r.catFile(ctx, "--batch=%(objectsize)", objects)
	if err != nil {
		return nil, err
	}
	stored := make([][]byte, len(objects))
	for i := range stored { // a line with the size, the content, and an empty line
		line, content, _ := strings.Cut(rest, "\n")
		size, err := strconv.Atoi(line)
		if err != nil || size >= len(content) {
			return nil, fmt.Errorf("git cat-file: cannot read %q", line)
		}
		stored[i], rest = []byte(content[:size]), content[size+1:]
	}
	return stored, nil
}

// Empty makes a repository without a commit in an empty folder. FileAt can then
// fetch into it, and what it fetches stays out of the checkout of a project.
func Empty(ctx context.Context, runner execx.Runner, dir string) (*Repo, error) {
	repo := Open(runner, dir)
	_, err := repo.git(ctx, "init", "--quiet")
	return repo, err
}

// FileAt returns a file as it was in a commit, which must be the full hash. It
// asks the remote for a commit that the repository does not have.
func (r *Repo) FileAt(ctx context.Context, url, token, commit, name string, limit int) ([]byte, error) {
	existing, err := r.Existing(ctx, []string{commit})
	if err != nil {
		return nil, err
	}
	if !existing[commit] {
		if !fullCommit.MatchString(commit) {
			return nil, fmt.Errorf("%q is not a full commit hash", commit)
		}
		messages, err := r.runner.Run(ctx, execx.Command{
			Dir: r.Dir, Name: "git", Env: environment(token), Timeout: networkTimeout,
			Args: []string{"fetch", "--quiet", "--depth", "1", "--no-tags", "--", url, commit},
		})
		if err != nil {
			return nil, fmt.Errorf("git fetch: %w%s", err, detail(messages))
		}
	}
	if strings.Contains(name, "\n") {
		return nil, fmt.Errorf("%q is not the name of a file", name)
	}
	found, err := r.read(ctx, []string{commit + ":" + name}, limit)
	if errors.Is(err, errMissing) {
		return nil, fmt.Errorf("commit %s does not have a file %s", commit, name)
	}
	if err != nil {
		return nil, fmt.Errorf("commit %s does not have a file %s that can be read: %w", commit, name, err)
	}
	return found[0], nil
}

// catFile asks git about many objects in one call.
func (r *Repo) catFile(ctx context.Context, option string, objects []string) (string, error) {
	var output strings.Builder
	messages, err := r.runner.Run(ctx, execx.Command{
		Dir: r.Dir, Name: "git", Args: []string{"cat-file", option}, Env: environment(""),
		Stdin: strings.Join(objects, "\n") + "\n", Stdout: &output,
	})
	if err != nil {
		return "", fmt.Errorf("git cat-file: %w%s", err, detail(messages))
	}
	return output.String(), nil
}

// change is one file in the raw form of a diff.
type change struct {
	name     string
	from, to string // the modes
	object   string // what git stores now, when the file is staged
}

// gone is the mode of a file that is not there.
const gone = "000000"

var rawOptions = []string{"--raw", "-z", "--no-renames", "--no-abbrev"}

func readRaw(output string) ([]change, error) {
	var changes []change
	fields := strings.Split(output, "\x00")
	for i := 0; i+1 < len(fields); i += 2 {
		parts := strings.Fields(strings.TrimPrefix(fields[i], ":"))
		if len(parts) < 5 {
			return nil, fmt.Errorf("git diff: cannot read %q", fields[i])
		}
		changes = append(changes, change{name: fields[i+1], from: parts[0], to: parts[1], object: parts[3]})
	}
	return changes, nil
}
