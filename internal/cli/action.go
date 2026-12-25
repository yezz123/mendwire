package cli

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/spf13/cobra"

	"github.com/yezz123/mendwire/internal/gitx"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/report"
)

// actionInputs are the inputs of action.yml. GitHub hands them over as text, and
// an input without a value and a default is empty.
type actionInputs struct {
	Directory     string `json:"directory"`
	RootFS        string `json:"rootfs"`
	Config        string `json:"config"`
	TrivyReport   string `json:"trivy-report"`
	Also          string `json:"also"`
	FailOn        string `json:"fail-on"`
	IgnoreUnfixed string `json:"ignore-unfixed"`
	OnlyNew       string `json:"only-new"`
	AllowPartial  string `json:"allow-partial"`
	Summary       string `json:"summary"`
	SARIFFile     string `json:"sarif-file"`
	JSONFile      string `json:"json-file"`
	MarkdownFile  string `json:"markdown-file"`
	GitHubToken   string `json:"github-token"` // arrives as GITHUB_TOKEN too, where githubToken finds it
}

// actionSettings are the inputs in the form that a check takes, with what only
// the action has.
type actionSettings struct {
	checkOptions
	onlyNew bool
	summary bool
}

// actionCommand is all that action.yml runs. It is not a script in that file, so
// that tests cover it.
func (a *App) actionCommand() *cobra.Command {
	return &cobra.Command{
		Use:    "action",
		Short:  "Check a project with the inputs and outputs of action.yml",
		Hidden: true,
		Args:   cobra.NoArgs,
		RunE:   func(command *cobra.Command, _ []string) error { return a.action(command.Context()) },
	}
}

// action checks a project and writes the outputs, also when the check fails or
// cannot finish.
func (a *App) action(ctx context.Context) error {
	outputs, err := a.actionCheck(ctx)
	result := outcome(err)
	if result == resultError {
		a.workflow().annotate("error", err.Error())
		err = errShown
	}
	outputs = append([]output{{"result", result}, {"version", Version()}}, outputs...)
	return cmp.Or(a.workflow().setOutputs(outputs), err)
}

func (a *App) actionCheck(ctx context.Context) ([]output, error) {
	inputs, err := parseInputs(a.Getenv("INPUTS"))
	if err != nil {
		return nil, err
	}
	settings, err := inputs.settings()
	if err != nil {
		return nil, err
	}
	// A new folder each time, because a job can use the action more than once.
	folder, err := os.MkdirTemp(a.Getenv("RUNNER_TEMP"), "mendwire-")
	if err != nil {
		return nil, err
	}
	if settings.onlyNew {
		before, remove, err := a.beforeChange(ctx, settings.checkOptions, filepath.Join(folder, "before"))
		if err != nil {
			return nil, fmt.Errorf("only-new: %w", err)
		}
		defer remove()
		settings.baseline = before
	}
	checked, err := a.examine(ctx, settings.checkOptions)
	if err != nil {
		return nil, err
	}
	outputs, err := a.publishReport(checked, inputs, folder, settings.summary)
	if err != nil {
		return outputs, err
	}
	partial := settings.allowPartial && !checked.Decided()
	if partial {
		a.workflow().annotate("warning", incomplete(slices.Concat(checked.Problems, checked.Undecided)).Error())
	}
	err = verdict(checked, settings.allowPartial)
	switch {
	case errors.Is(err, errFindings):
		a.workflow().annotate("error", report.Verdict(checked))
	case err == nil && !partial && checked.Components == 0 && checked.Reports == 0 && checked.OwnFiles == nil: // maybe the wrong folder
		a.workflow().annotate("warning", report.Verdict(checked))
	}
	return outputs, err
}

// parseInputs reads what toJSON(inputs) writes in action.yml. GitHub only warns
// about an input that does not exist. Here it is an error, because a misspelled
// one could make a check pass.
func parseInputs(text string) (actionInputs, error) {
	var inputs actionInputs
	if text == "" {
		return inputs, errors.New("INPUTS is empty: this command is only for action.yml, so use `mendwire check`")
	}
	decoder := json.NewDecoder(strings.NewReader(text))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&inputs); err != nil {
		return inputs, fmt.Errorf("inputs of the action: %w", err)
	}
	seen := map[string]bool{}
	for _, path := range []string{inputs.SARIFFile, inputs.JSONFile, inputs.MarkdownFile} {
		if path == "" {
			continue // it gets one of its own
		}
		if strings.ContainsAny(path, "\r\n") { // no output could hold it
			return inputs, errors.New("sarif-file, json-file and markdown-file take a path without a line break")
		}
		if path = filepath.Clean(path); seen[path] {
			return inputs, fmt.Errorf("two reports have the path %s, so only one would be left", path)
		}
		seen[path] = true
	}
	return inputs, nil
}

// settings translates the inputs. A value such as "yes" is an error, because it
// would otherwise mean false.
func (i actionInputs) settings() (actionSettings, error) {
	settings := actionSettings{
		dir: cmp.Or(i.Directory, "."), rootFS: i.RootFS, configPath: i.Config, trivyReport: i.TrivyReport, failOn: i.FailOn,
	}
	for name := range strings.FieldsFuncSeq(i.Also, func(char rune) bool { return char == ',' || unicode.IsSpace(char) }) {
		settings.also = append(settings.also, name)
	}
	if settings.rootFS != "" && settings.dir != "." {
		return settings, errors.New("use either directory or rootfs, not both")
	}
	ignoreUnfixed := false
	for _, input := range []struct {
		name, value string
		on          *bool
	}{
		{"ignore-unfixed", i.IgnoreUnfixed, &ignoreUnfixed},
		{"only-new", i.OnlyNew, &settings.onlyNew},
		{"allow-partial", i.AllowPartial, &settings.allowPartial},
		{"summary", i.Summary, &settings.summary},
	} {
		switch strings.ToLower(input.value) {
		case "true":
			*input.on = true
		case "false", "":
		default:
			return settings, fmt.Errorf("the input %s is %q: use true or false", input.name, input.value)
		}
	}
	if i.IgnoreUnfixed != "" { // otherwise the configuration decides
		settings.ignoreUnfixed = &ignoreUnfixed
	}
	return settings, nil
}

// withoutChange names the commit without the change that this run tests, or
// returns "" when it tests none. GitHub merges a pull request into its branch to
// test it, so that is the commit before the merge. No other merge will do: in the
// branch of the pull request, the commit before a merge has a part of the change
// already. A merge queue names the commit itself.
func (a *App) withoutChange() string {
	if merged, _ := path.Match("refs/pull/*/merge", a.Getenv("GITHUB_REF")); merged {
		return "HEAD^1"
	}
	return a.Getenv("MERGE_QUEUE_BASE")
}

// beforeChange checks out the project as it is without the change that this run
// tests, in the folder tree. It returns "" when there is no change, and for a
// project that the change adds.
func (a *App) beforeChange(ctx context.Context, options checkOptions, tree string) (dir string, remove func(), err error) {
	if options.rootFS != "" {
		return "", nil, errors.New("this compares two versions of a project, so it does not work with rootfs")
	}
	older := a.withoutChange()
	if older == "" {
		a.workflow().annotate("notice", "only-new has no effect here, because this run tests no pull request. Everything counts.")
		return "", func() {}, nil
	}
	if _, err := os.Stat(options.dir); err != nil { // in a missing folder, git looks missing itself
		return "", nil, err
	}
	repository := gitx.Open(a.Runner, options.dir)
	dir, err = repository.Before(ctx, a.Getenv("GITHUB_SHA"), older, tree)
	switch {
	case errors.Is(err, gitx.ErrSubmodule): // its commits are not those of the pull request
		a.workflow().annotate("notice", "only-new has no effect in a git submodule. Everything there counts.")
		return "", func() {}, nil
	case errors.Is(err, gitx.ErrShallow):
		return "", nil, errors.New("set fetch-depth: 2 in actions/checkout, or 0 for a merge queue, so that it also gets the branch without the change")
	case errors.Is(err, gitx.ErrOtherCommit):
		return "", nil, errors.New("leave ref out of actions/checkout, so that it gets the change merged into its branch")
	case err != nil:
		return "", nil, err
	}
	remove = func() {
		if err := repository.RemoveTree(context.WithoutCancel(ctx), tree); err != nil {
			a.logger().Warn("the older version of the project is still there", "folder", tree, "error", err)
		}
	}
	if _, err := os.Stat(dir); errors.Is(err, os.ErrNotExist) {
		dir = ""
	}
	return dir, remove, nil
}

// publishReport writes the report to the log, the summary and the files, and
// returns the outputs.
func (a *App) publishReport(checked report.Report, inputs actionInputs, folder string, summary bool) ([]output, error) {
	outputs := counts(checked)
	workflow := a.workflow()
	if err := workflow.quote(func(w io.Writer) error { return report.Table(w, checked) }); err != nil {
		return outputs, err
	}
	if summary {
		var markdown strings.Builder
		if err := report.Markdown(&markdown, checked); err != nil {
			return outputs, err
		}
		if err := workflow.addSummary(markdown.String()); err != nil {
			return outputs, err
		}
	}
	for _, wanted := range []struct{ output, format, path string }{
		{"sarif-file", "sarif", cmp.Or(inputs.SARIFFile, filepath.Join(folder, "mendwire.sarif"))},
		{"json-file", "json", cmp.Or(inputs.JSONFile, filepath.Join(folder, "mendwire.json"))},
		{"markdown-file", "markdown", cmp.Or(inputs.MarkdownFile, filepath.Join(folder, "mendwire.md"))},
	} {
		file, err := newReportFile(wanted.format, wanted.path)
		if err != nil {
			return outputs, err
		}
		if err := file.save(checked); err != nil {
			return outputs, err
		}
		outputs = append(outputs, output{wanted.output, file.path})
	}
	return outputs, nil
}

func counts(checked report.Report) []output {
	exploited := 0
	for _, finding := range checked.Findings {
		if finding.Advisory.Exploited != nil {
			exploited++
		}
	}
	own := "" // nobody looked
	if checked.OwnFiles != nil {
		own = strconv.Itoa(len(checked.OwnFiles.Found))
	}
	outputs := []output{
		{"findings", strconv.Itoa(len(checked.Findings))},
		{"own-files", own},
		{"failing", strconv.Itoa(checked.Failing)},
		{"exploited", strconv.Itoa(exploited)},
	}
	rated := checked.Severities()
	for severity := model.SeverityCritical; severity >= model.SeverityUnknown; severity-- {
		outputs = append(outputs, output{severity.String(), strconv.Itoa(rated[severity])})
	}
	return outputs
}
