package gitx

import (
	"context"
	"crypto/sha256"
	"fmt"
	"strconv"
	"strings"

	"github.com/yezz123/mendwire/internal/execx"
)

// ReadRefs is where MarkRead keeps its references in a clone.
const ReadRefs = "refs/mendwire/read/"

// References returns a text that changes with every new, moved or deleted branch
// or tag of a repository, without a clone.
func References(ctx context.Context, runner execx.Runner, url, token string) (string, error) {
	listed, err := listRemote(ctx, runner, url, token, "--heads", "--tags")
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", sha256.Sum256([]byte(listed))), nil
}

// CloneHistory makes a clone with the commits of all branches and tags. It checks
// out no files, because a .gitattributes file could hide others from git log.
func CloneHistory(ctx context.Context, runner execx.Runner, url, token, dir string) (*Repo, error) {
	return cloneWith(ctx, runner, url, "", token, dir, "--no-single-branch", "--tags", "--no-checkout")
}

// CheckOut writes the files with these names, if the commit has them, and returns
// a text that changes with their content.
func (r *Repo) CheckOut(ctx context.Context, commit string, names ...string) (string, error) {
	listed, err := r.git(ctx, append([]string{"ls-tree", commit, "--"}, names...)...)
	if err != nil {
		return "", err
	}
	args := []string{"checkout", "--quiet", commit, "--"}
	for line := range strings.Lines(listed) {
		_, name, _ := strings.Cut(strings.TrimSpace(line), "\t")
		args = append(args, name)
	}
	if listed != "" {
		_, err = r.git(ctx, args...)
	}
	return listed, err
}

// Tips returns the commits at the end of all branches and tags. All others can be
// reached from them.
func (r *Repo) Tips(ctx context.Context) ([]string, error) {
	output, err := r.git(ctx, "rev-list", "--no-walk", "--all")
	return strings.Fields(output), err
}

// Existing returns those of the commits that the clone has. The others belonged
// to branches that somebody deleted or rewrote.
func (r *Repo) Existing(ctx context.Context, commits []string) (map[string]bool, error) {
	existing := map[string]bool{}
	var input, output strings.Builder
	for _, commit := range commits {
		if fullCommit.MatchString(commit) {
			input.WriteString(commit + "\n")
		}
	}
	if input.Len() == 0 {
		return existing, nil
	}
	messages, err := r.runner.Run(ctx, execx.Command{
		Dir: r.Dir, Name: "git", Args: []string{"cat-file", "--batch-check"}, Env: environment(""), Stdin: input.String(), Stdout: &output,
	})
	if err != nil {
		return nil, fmt.Errorf("git cat-file: %w%s", err, detail(messages))
	}
	for line := range strings.Lines(output.String()) {
		if fields := strings.Fields(line); len(fields) == 3 && fields[1] == "commit" {
			existing[fields[0]] = true
		}
	}
	return existing, nil
}

// MarkRead makes a reference below ReadRefs for each of the commits, so that a
// tool can leave out everything that can be reached from them.
func (r *Repo) MarkRead(ctx context.Context, commits map[string]bool) error {
	if len(commits) == 0 {
		return nil
	}
	var input strings.Builder
	for commit := range commits {
		fmt.Fprintf(&input, "create %s%s %s\n", ReadRefs, commit, commit)
	}
	messages, err := r.runner.Run(ctx, execx.Command{Dir: r.Dir, Name: "git", Args: []string{"update-ref", "--stdin"}, Env: environment(""), Stdin: input.String()})
	if err != nil {
		return fmt.Errorf("git update-ref: %w%s", err, detail(messages))
	}
	return nil
}

// Origin says where a line comes from: the commit that wrote it, and the file and
// the line there.
type Origin struct {
	Commit, File string
	Line         int
}

// Origins returns the origins of some lines of a file. It never sees the lines
// themselves.
func (r *Repo) Origins(ctx context.Context, commit, file string, lines []int) ([]Origin, error) {
	args := []string{"-c", "core.quotePath=false", "blame", "--incremental"}
	for _, line := range lines {
		args = append(args, fmt.Sprintf("-L%d,%d", line, line))
	}
	output, err := r.git(ctx, append(args, commit, "--", file)...)
	if err != nil {
		return nil, err
	}
	// An entry starts with the commit, its line, the line now and the number of
	// lines. It ends with the name of the file.
	var origins []Origin
	var origin Origin
	for line := range strings.Lines(output) {
		line = strings.TrimSuffix(line, "\n")
		if name, last := strings.CutPrefix(line, "filename "); last {
			origin.File = name
			origins = append(origins, origin)
		} else if fields := strings.Fields(line); len(fields) == 4 && fullCommit.MatchString(fields[0]) {
			origin.Commit = fields[0]
			origin.Line, _ = strconv.Atoi(fields[1])
		}
	}
	return origins, nil
}
