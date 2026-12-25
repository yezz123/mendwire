package scanner

import (
	"cmp"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/goccy/go-yaml"

	"github.com/yezz123/mendwire/internal/execx"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/redact"
	"github.com/yezz123/mendwire/rules"
)

// Unread is the rule for a file that Opengrep could not read completely. Its
// parser does not know everything that a language allows, so this is no reason
// to fail, but it must not stay silent.
const Unread = "unread"

const (
	ruleFolder = "/rules" // inside the container
	// maxExclude keeps the command short enough for every system. What is over it
	// is still left out of the result.
	maxExclude = 500
	// Rules that start like this never find anything. See rules/mendwire/reading.yml.
	readingRule = "reading"
)

//go:embed opengrep.Dockerfile
var opengrepImage string

// Opengrep leaves out code of others, code that a program wrote, and tests, which
// do on purpose what a rule warns of.
var foreign = []string{"node_modules", "vendor", "*.min.js", "*.blade.php"}

var tests = []string{
	"test", "tests", "__tests__", "spec", "specs", "e2e", "testdata", "fixtures", "__mocks__",
	"*.test.*", "*.spec.*", "*_test.go", "test_*.py", "*_test.py", "*Test.java", "*Tests.java", "*Test.php", "*_spec.rb", "*_test.rb", "*Tests.cs",
}

// IsTest reports whether a file or one of its folders has the name of a test.
func IsTest(file string) bool { return named(tests, file) }

// LeavesOut reports whether Opengrep does not look at a file because of its name.
func LeavesOut(file string) bool { return named(foreign, file) || IsTest(file) }

// named does the same as the option --exclude: each pattern is about one part of a
// path.
func named(patterns []string, file string) bool {
	return slices.ContainsFunc(strings.Split(file, "/"), func(part string) bool {
		return slices.ContainsFunc(patterns, func(pattern string) bool {
			matches, err := path.Match(pattern, part)
			return err == nil && matches
		})
	})
}

// rule is what Mendwire says about a finding of a rule. It comes from the rule
// and never from the report, which quotes the code of the project.
type rule struct {
	title, url string
	severity   model.Severity
}

var weaknessNumber = regexp.MustCompile(`CWE-(\d+)`)

// codeRules reads the rules that are part of the program.
var codeRules = sync.OnceValues(func() (map[string]rule, error) { return readRules(rules.Files()) })

func readRules(files fs.FS) (map[string]rule, error) {
	known := map[string]rule{}
	err := fs.WalkDir(files, ".", func(name string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() || filepath.Ext(name) != ".yml" {
			return err
		}
		text, err := fs.ReadFile(files, name)
		if err != nil {
			return err
		}
		var file struct {
			Rules []struct {
				ID       string `yaml:"id"`
				Message  string `yaml:"message"`
				Severity string `yaml:"severity"`
				Metadata struct {
					CWE      any    `yaml:"cwe"` // one text or a list
					Title    string `yaml:"shortDescription"`
					Severity string `yaml:"security-severity"`
				} `yaml:"metadata"`
			} `yaml:"rules"`
		}
		if err := yaml.Unmarshal(text, &file); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		for _, entry := range file.Rules {
			if _, twice := known[entry.ID]; twice || entry.ID == "" || entry.ID == Unread {
				return fmt.Errorf("%s: the name %q is missing or taken", name, entry.ID)
			}
			next := rule{title: cmp.Or(entry.Metadata.Title, strings.TrimSpace(entry.Message))}
			if number := weaknessNumber.FindStringSubmatch(fmt.Sprint(entry.Metadata.CWE)); number != nil {
				next.url = "https://cwe.mitre.org/data/definitions/" + number[1] + ".html"
			}
			if next.severity, err = ruleSeverity(entry.Severity, entry.Metadata.Severity); err != nil {
				return fmt.Errorf("%s: %s: %w", name, entry.ID, err)
			}
			known[entry.ID] = next
		}
		return nil
	})
	return known, err
}

// ruleSeverity reads how bad a finding is. Nothing is critical, because no rule
// can know what the code protects.
func ruleSeverity(level, detailed string) (model.Severity, error) {
	if detailed != "" && !strings.EqualFold(detailed, "info") {
		severity, err := model.ParseSeverity(detailed)
		return min(max(severity, model.SeverityLow), model.SeverityHigh), err
	}
	switch {
	case detailed != "" || level == "INFO":
		return model.SeverityLow, nil
	case level == "WARNING":
		return model.SeverityMedium, nil
	case level == "ERROR":
		return model.SeverityHigh, nil
	}
	return model.SeverityUnknown, fmt.Errorf("unknown severity %q", level)
}

// prepareCode writes the rules into dir, and lets Docker build an image from the
// program of Opengrep.
func (s *Scanner) prepareCode(ctx context.Context, dir string) error {
	if !s.Runner.Available("docker") {
		return errors.New("docker is not installed")
	}
	s.ruleDir = filepath.Join(dir, "rules")
	if err := os.CopyFS(s.ruleDir, rules.Files()); err != nil {
		return err
	}
	name := &limited{}
	messages, err := s.Runner.Run(ctx, execx.Command{
		Name: "docker", Args: []string{"build", "--quiet", "--load", "-"}, Env: []string{"DOCKER_BUILDKIT=1"},
		Stdin: opengrepImage, Stdout: name, Timeout: timeout,
	})
	if err != nil {
		return fmt.Errorf("its image could not be built: %w: %s", err, redact.LastLine(messages))
	}
	if s.opengrep = strings.TrimSpace(name.buffer.String()); !strings.HasPrefix(s.opengrep, "sha256:") {
		return errors.New("its image could not be built: docker did not name it")
	}
	return nil
}

// code runs Opengrep on the project's code. A notice says when it could not follow
// all input from file to file.
func (s *Scanner) code(ctx context.Context, dir string, exclude []string) ([]model.Weakness, []model.Notice, error) {
	if s.noCode != nil {
		return nil, nil, fmt.Errorf("%s could not run: %w", Opengrep, s.noCode)
	}
	if s.opengrep == "" {
		return nil, nil, fmt.Errorf("%s could not run: nobody prepared it", Opengrep)
	}
	known, err := codeRules()
	if err != nil {
		return nil, nil, err
	}
	args := []string{
		"scan", "--config", ruleFolder, "--json", "--quiet", "--no-rewrite-rule-ids",
		// The project cannot switch anything off.
		"--disable-nosem", "--no-git-ignore", "--x-ignore-semgrepignore-files",
		"--jobs", "4", "--timeout", "10", "--max-target-bytes", "0",
	}
	for _, name := range slices.Concat(foreign, tests) {
		args = append(args, "--exclude", name)
	}
	// Installed packages in a folder with another name would take minutes. The
	// slash says that the name starts at the top, as it does for Mendwire.
	for _, name := range exclude[:min(len(exclude), maxExclude)] {
		if !strings.ContainsAny(name, `*?[]!\`) {
			args = append(args, "--exclude", "/"+name)
		}
	}
	look := func(more ...string) ([]byte, error) {
		return s.offline(ctx, Opengrep, dir, nil, []string{"--volume", s.ruleDir + ":" + ruleFolder + ":ro"}, slices.Concat(args, more, []string{checkout})...)
	}
	// Input often comes in through one file, and does harm in another one.
	var found []model.Weakness
	if report, err := look(followInput...); err == nil {
		all, missed, err := readCode(report, known)
		if err != nil || !missed {
			return all, nil, err
		}
		found = all
	}
	// In a large project, that can need too much time or memory. Opengrep then
	// drops a rule, or a file, completely. Looking at each file alone is fast.
	report, err := look()
	if err != nil {
		return nil, nil, err
	}
	alone, missed, err := readCode(report, known)
	if err != nil {
		return nil, nil, err
	}
	if missed {
		return nil, nil, fmt.Errorf("%s did not finish: a rule needed too much time or memory", Opengrep)
	}
	found = append(found, alone...)
	slices.SortFunc(found, model.CompareWeaknesses)
	return slices.Compact(found), []model.Notice{{
		Title:  notFollowed,
		Detail: "The project is too large for that, or too unusual. Each file was still checked on its own, so only a mistake that spans several files can be missing.",
	}}, nil
}

// notFollowed is the title of the notice about a less thorough look.
const notFollowed = "Opengrep could not follow all input from file to file"

// Followed reports whether Opengrep looked as thoroughly as it can.
func (w *Weaknesses) Followed() bool {
	return !slices.ContainsFunc(w.Notices, func(notice model.Notice) bool { return notice.Title == notFollowed })
}

// Code looks for mistakes in the code again, after a change. It fails when the look
// is less thorough, because a mistake that it does not find could still be there.
func (s *Scanner) Code(ctx context.Context, dir string, exclude []string) ([]model.Weakness, error) {
	found, notices, err := s.code(ctx, dir, exclude)
	if err == nil && len(notices) > 0 {
		err = fmt.Errorf("%s could not follow all input from file to file", Opengrep)
	}
	return found, err
}

// CodeRule returns what a rule for mistakes in code finds, and whether Mendwire has
// one with this name.
func CodeRule(name string) (title string, severity model.Severity, known bool) {
	all, err := codeRules()
	if err != nil {
		return "", 0, false
	}
	found, known := all[name]
	return found.title, found.severity, known && !strings.HasPrefix(name, readingRule)
}

// followInput has limits for each rule, in seconds and MiB. Without them, a
// project with 2,000 files took all the memory that Docker had.
var followInput = []string{"--enable-interfile", "--interfile-timeout", "60", "--max-memory", "3000"}

// readCode reads Opengrep's report. The report also quotes the code, which this
// code does not read. It says that something is missed when Opengrep dropped a
// rule, or did not use some rules on a file.
func readCode(report []byte, known map[string]rule) (found []model.Weakness, missed bool, err error) {
	type place struct {
		Line int `json:"line"`
	}
	var parsed struct {
		Results []struct {
			Rule  string `json:"check_id"`
			File  string `json:"path"`
			Start place  `json:"start"`
		} `json:"results"`
		Errors []struct {
			Level   string `json:"level"`
			Message string `json:"message"`
			File    string `json:"path"`
			Spans   []struct {
				Start place `json:"start"`
			} `json:"spans"`
		} `json:"errors"`
		Paths *struct{} `json:"paths"`
	}
	if json.Unmarshal(report, &parsed) != nil || parsed.Paths == nil { // its error could quote the report
		return nil, false, fmt.Errorf("the report of %s could not be read", Opengrep)
	}
	for _, result := range parsed.Results {
		rule, ok := known[result.Rule]
		if !ok {
			return nil, false, fmt.Errorf("the report of %s names a rule that Mendwire does not know", Opengrep)
		}
		if !strings.HasPrefix(result.Rule, readingRule) {
			found = append(found, model.Weakness{
				Tool: Opengrep, Rule: result.Rule, Title: rule.title, URL: rule.url, Severity: rule.severity,
				File: inside(result.File), Line: result.Start.Line,
			})
		}
	}
	named := map[string]bool{}
	for _, problem := range parsed.Errors {
		switch {
		case problem.Level == "error" && !strings.HasPrefix(problem.File, checkout+"/"):
			return nil, false, fmt.Errorf("%s could not use its rules", Opengrep)
		case problem.File == "":
			// Every search from file to file ends after a few steps.
			missed = missed || !strings.Contains(problem.Message, "the interfile search stopped at depth")
		case !named[problem.File]:
			named[problem.File] = true
			unread := model.Weakness{
				Tool: Opengrep, Rule: Unread, Title: "this file could not be checked completely", Severity: model.SeverityLow, File: inside(problem.File),
			}
			if len(problem.Spans) > 0 {
				unread.Line = problem.Spans[0].Start.Line
			}
			found = append(found, unread)
		}
	}
	slices.SortFunc(found, model.CompareWeaknesses)
	return slices.Compact(found), missed, nil // one line can hold a mistake twice
}

// codeTimeout is longer than that of the other tools, because following input
// through thousands of files takes minutes.
const codeTimeout = 30 * time.Minute

// InCode returns the places in the code that a rule found, which an agent can
// judge.
func (w *Weaknesses) InCode() []model.Weakness {
	var found []model.Weakness
	for _, one := range w.Found {
		if one.Tool == Opengrep && one.Rule != Unread {
			found = append(found, one)
		}
	}
	return found
}
