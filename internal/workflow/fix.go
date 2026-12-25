package workflow

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"strings"
)

// Result is a workflow after its repairs.
type Result struct {
	Content []byte
	// Done has one entry for each place that changed.
	Done []Repair
	// Solved lists the problems that are gone. One change can solve several.
	Solved []Problem
	Left   []Left
}

// edit changes one line, or adds some below it.
type edit struct {
	repair  Repair
	line    int
	replace bool
	text    []string
	// meaning makes the same change in what the file means.
	meaning func(values map[string]any)
}

// Fix repairs what it can. The same file, problems and tags always give the same
// result. It changes no other line, and it makes sure that nothing else in the
// file means something new.
func Fix(ctx context.Context, content []byte, problems []Problem, tags *Tags) (Result, error) {
	f, err := parse(content)
	if err != nil {
		return Result{}, err
	}
	result := Result{Content: content}
	var edits []edit
	for _, problem := range problems {
		made, err := f.plan(ctx, problem, tags)
		if ctx.Err() != nil {
			return Result{}, ctx.Err()
		}
		if err != nil {
			result.Left = append(result.Left, Left{problem, err.Error()})
			continue
		}
		result.Solved = append(result.Solved, problem)
		same := func(e edit) bool { return e.repair.Rule == problem.Rule && e.line == made.line }
		if !slices.ContainsFunc(edits, same) {
			edits = append(edits, made)
		}
	}
	if len(edits) == 0 {
		return result, nil
	}
	slices.SortStableFunc(edits, func(a, b edit) int { return a.line - b.line })
	result.Content = f.write(edits)
	for _, made := range edits {
		result.Done = append(result.Done, made.repair)
	}
	return result, f.verify(result.Content, edits)
}

func (f *file) plan(ctx context.Context, problem Problem, tags *Tags) (edit, error) {
	var made edit
	var err error
	switch problem.Rule {
	case Unpinned:
		made, err = f.pin(ctx, problem.Line, tags)
	case Credentials:
		made, err = f.dropKey(problem.Line)
	case Permissions:
		made, err = f.narrow(problem.Line)
	default:
		err = errors.New("there is no repair for this rule")
	}
	made.repair.Problem = problem
	return made, err
}

// write returns the file with the edits.
func (f *file) write(edits []edit) []byte {
	var lines []string
	for number := 0; number <= len(f.lines); number++ {
		text := []string{f.line(number)}
		if number == 0 {
			text = nil
		}
		for _, made := range edits {
			if made.line == number && made.replace {
				text = slices.Clone(made.text)
			}
		}
		for _, made := range edits {
			if made.line == number && !made.replace {
				text = append(text, made.text...)
			}
		}
		lines = append(lines, text...)
	}
	return []byte(strings.Join(lines, f.newline))
}

// verify reads the new file, and compares all of it with what it should mean.
func (f *file) verify(content []byte, edits []edit) error {
	after, err := parse(content)
	if err != nil {
		return fmt.Errorf("the repair would break the file: %w", err)
	}
	for _, made := range edits {
		made.meaning(f.values)
	}
	if !reflect.DeepEqual(f.values, after.values) {
		return errors.New("the repair would change something else in the file")
	}
	return nil
}

// find returns the step with a problem in one of its first lines.
func (f *file) find(matches func(step) bool) *step {
	for _, job := range f.jobs {
		if index := slices.IndexFunc(job.steps, matches); index >= 0 {
			return &job.steps[index]
		}
	}
	return nil
}

// table returns the table of a step in the meaning of the file. If there is none,
// the change gets lost, and verify notices that.
func (f *file) table(values map[string]any, at *step) map[string]any {
	steps, _ := f.job(values, at.job)["steps"].([]any)
	if at.index < len(steps) {
		if step, ok := steps[at.index].(map[string]any); ok {
			return step
		}
	}
	return map[string]any{}
}

func (f *file) job(values map[string]any, index int) map[string]any {
	jobs, _ := values["jobs"].(map[string]any)
	if job, ok := jobs[f.jobs[index].name].(map[string]any); ok {
		return job
	}
	return map[string]any{}
}

var (
	usesLine = regexp.MustCompile(`^([ ]*(?:- +)?uses: +)(["']?)([^\s"'#]+)(["']?)([ \t]+#.*)?[ \t]*$`)
	withLine = regexp.MustCompile(`^[ ]*(?:- +)?with:[ \t]*(#.*)?$`)
	// used splits an action with a version, such as github/codeql-action/init@v3.
	used = regexp.MustCompile(`^([\w.-]+/[\w.-]+)((?:/[\w.-]+)*)@([^@]+)$`)
	// versionTag leaves out names such as "main", which mean "the newest".
	versionTag = regexp.MustCompile(`^v?\d[\w.+-]*$`)
)

var errWritten = errors.New("the line is written in a way that Mendwire does not change")

// readUses returns the parts of the line that names an action.
func (f *file) readUses(uses *setting) ([]string, error) {
	parts := usesLine.FindStringSubmatch(f.line(uses.line))
	if parts == nil || parts[2] != parts[4] || parts[3] != uses.text {
		return nil, errWritten
	}
	return parts, nil
}

// pin replaces the tag of an action with the commit that it points to today.
func (f *file) pin(ctx context.Context, line int, tags *Tags) (edit, error) {
	uses, owner := f.usesAt(line)
	if uses == nil {
		return edit{}, errors.New("no action is named in this line")
	}
	parts, err := f.readUses(uses)
	if err != nil {
		return edit{}, err
	}
	action := used.FindStringSubmatch(uses.text)
	if action == nil {
		return edit{}, errors.New("it names no version")
	}
	repository, folder, ref := action[1], action[2], action[3]
	switch {
	case !versionTag.MatchString(ref):
		return edit{}, fmt.Errorf("%s is not a version, so a person has to choose one", ref)
	case strings.EqualFold(repository, "slsa-framework/slsa-github-generator"):
		return edit{}, errors.New("this workflow has to be used by its tag")
	}
	found, err := tags.find(ctx, repository, ref)
	if err != nil {
		return edit{}, err
	}
	value := repository + folder + "@" + found.Commit
	text := parts[1] + parts[2] + value + parts[2] + " # " + found.Version
	if comment := strings.TrimSpace(parts[5]); !numbers.MatchString(strings.TrimSpace(strings.TrimLeft(comment, "#"))) && comment != "" {
		text += " " + comment // it says something else than the version
	}
	return edit{
		repair: Repair{Action: repository + folder, Ref: ref, Pin: found}, line: line, replace: true, text: []string{text},
		meaning: func(values map[string]any) { owner(values)["uses"] = value },
	}, nil
}

// usesAt returns what a line uses, and where that is in the meaning of the file.
func (f *file) usesAt(line int) (*setting, func(map[string]any) map[string]any) {
	for i, job := range f.jobs {
		if job.uses != nil && job.uses.line == line {
			return job.uses, func(values map[string]any) map[string]any { return f.job(values, i) }
		}
	}
	at := f.find(func(s step) bool { return s.uses != nil && s.uses.line == line })
	if at == nil {
		return nil, nil
	}
	return at.uses, func(values map[string]any) map[string]any { return f.table(values, at) }
}

const persist = "persist-credentials"

// dropKey tells a checkout not to leave its key for the steps after it.
func (f *file) dropKey(line int) (edit, error) {
	at := f.find(func(s step) bool { return s.uses != nil && (s.line == line || s.uses.line == line) })
	if at == nil {
		return edit{}, errors.New("no action is named in this line")
	}
	action := used.FindStringSubmatch(at.uses.text)
	switch {
	case action == nil || !strings.EqualFold(action[1], "actions/checkout") || action[2] != "":
		return edit{}, errors.New("only actions/checkout has a repair")
	case action[3] == "v1" || strings.HasPrefix(action[3], "v1."):
		return edit{}, errors.New("this version of the checkout cannot do without the key")
	case at.with.has(persist):
		return edit{}, fmt.Errorf("the workflow sets %s itself", persist)
	case at.with.has("token") || at.with.has("ssh-key"):
		return edit{}, errors.New("the checkout has a key of its own, and only a person knows what for")
	}
	if _, err := f.readUses(at.uses); err != nil {
		return edit{}, err
	}
	for _, later := range f.jobs[at.job].steps[at.index+1:] {
		if err := later.leavesServerAlone(); err != nil {
			return edit{}, err
		}
	}
	made := edit{repair: Repair{Action: action[1]}, line: at.uses.line}
	if at.with == nil {
		indent := strings.Repeat(" ", at.uses.column-1)
		made.text = []string{indent + "with:", indent + "  " + persist + ": false"}
	} else {
		if len(at.with.inner) == 0 || !withLine.MatchString(f.line(at.with.line)) {
			return edit{}, errWritten
		}
		made.line = at.with.line
		made.text = []string{strings.Repeat(" ", at.with.inner[0].Key.GetToken().Position.Column-1) + persist + ": false"}
	}
	made.meaning = func(values map[string]any) {
		step := f.table(values, at)
		if with, ok := step["with"].(map[string]any); ok {
			with[persist] = false
		} else {
			step["with"] = map[string]any{persist: false}
		}
	}
	return made, nil
}

// readOnly is all that a workflow may do after the repair.
const readOnly = "contents: read"

// wholeScalar matches a line that gives a workflow or a job all permissions.
var wholeScalar = regexp.MustCompile(`^( *)permissions: +(["']?)(read-all|write-all)(["']?)[ \t]*$`)

// narrow lets a workflow only read the code. It works for a workflow that does
// not say what it may do, and for one that takes everything. When it names single
// permissions, somebody has thought about them.
func (f *file) narrow(line int) (edit, error) {
	narrowed := func(table map[string]any) { table["permissions"] = map[string]any{"contents": "read"} }
	open := func(j job) bool { return j.permissions == nil }

	if f.permissions != nil && f.permissions.line == line {
		if err := f.onlyReads(open); err != nil {
			return edit{}, err
		}
		return f.replaceAll(line, narrowed)
	}
	for i, inner := range f.jobs {
		if inner.permissions != nil && inner.permissions.line == line {
			if err := f.onlyReads(func(j job) bool { return j.line == inner.line }); err != nil {
				return edit{}, err
			}
			return f.replaceAll(line, func(values map[string]any) { narrowed(f.job(values, i)) })
		}
	}
	missing := line <= f.first || slices.ContainsFunc(f.jobs, func(j job) bool { return j.line == line && open(j) })
	if f.permissions != nil || !missing {
		return edit{}, errors.New("the workflow names its permissions, and only a person knows which ones it needs")
	}
	if err := f.onlyReads(open); err != nil {
		return edit{}, err
	}
	above := f.jobsLine - 1 // the comment above the jobs is about them
	for strings.HasPrefix(f.line(above), "#") {
		above--
	}
	text := []string{"permissions:", "  " + readOnly}
	if above > 0 && strings.TrimSpace(f.line(above)) == "" {
		text = append(text, "")
	}
	return edit{line: above, text: text, meaning: narrowed}, nil
}

func (f *file) replaceAll(line int, meaning func(map[string]any)) (edit, error) {
	parts := wholeScalar.FindStringSubmatch(f.line(line))
	if parts == nil || parts[2] != parts[4] {
		return edit{}, errWritten
	}
	text := []string{parts[1] + "permissions:", parts[1] + "  " + readOnly}
	return edit{line: line, replace: true, text: text, meaning: meaning}, nil
}
