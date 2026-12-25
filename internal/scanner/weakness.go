package scanner

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/glob"
	"github.com/yezz123/mendwire/internal/model"
)

// Weaknesses is what the tools found in a project's own files.
type Weaknesses struct {
	// Checked lists the tools that finished. Only for these does finding
	// nothing mean anything.
	Checked  []string                 `json:"checked,omitempty"`
	Found    []model.Weakness         `json:"found,omitempty"`
	Accepted []model.AcceptedWeakness `json:"accepted,omitempty"`
	Problems []string                 `json:"problems,omitempty"`
	// Notices lists what a tool that finished did less thoroughly.
	Notices []model.Notice `json:"notices,omitempty"`
}

// Accept moves what the ignore entries cover out of the way.
func (w *Weaknesses) Accept(entries []config.Ignore, now time.Time) {
	w.Found = slices.DeleteFunc(w.Found, func(found model.Weakness) bool {
		index := slices.IndexFunc(entries, func(entry config.Ignore) bool { return entry.Covers(found, now) })
		if index >= 0 {
			w.Accepted = append(w.Accepted, model.AcceptedWeakness{Weakness: found, Reason: entries[index].Reason})
		}
		return index >= 0
	})
}

// Exclude drops what is in files that the configuration leaves out.
func (w *Weaknesses) Exclude(patterns []string) {
	w.Found = slices.DeleteFunc(w.Found, func(found model.Weakness) bool { return glob.MatchAny(patterns, found.File) })
}

// Secrets lists the files in which Gitleaks found a secret, but not those that
// only had one in an older commit.
func (w *Weaknesses) Secrets() []string {
	var files []string
	for _, found := range w.Found {
		if CheckOf(found) == Gitleaks && !slices.Contains(files, found.File) {
			files = append(files, found.File)
		}
	}
	return files
}

// skippedLine is what Gitleaks logs about a file or a folder that it may not
// read.
var skippedLine = regexp.MustCompile(`(?m) ERR skipping (?:file|directory): [^="]* error="(?:[^"\\]|\\.)*" path=(.+)$`)

// secrets runs Gitleaks. It hides the secrets in its report, and this code does
// not even read the fields that would hold them.
func (s *Scanner) secrets(ctx context.Context, dir string, exclude []string) ([]model.Weakness, error) {
	leaks, skipped, err := s.leaks(ctx, dir)
	if err == nil {
		err = unread(Gitleaks, skipped, exclude)
	}
	return weaknesses(leaks), err
}

// leaks also returns the files that Gitleaks could not read, as skippedLine
// matches them.
func (s *Scanner) leaks(ctx context.Context, dir string) (found []Leak, skipped [][]string, err error) {
	messages := &limited{}
	report, err := s.offline(ctx, Gitleaks, dir, messages, nil,
		"dir", checkout, "--redact=100", "--no-banner", "--no-color", "--log-level", "error", "--exit-code", "0", "--report-format", "json", "--report-path", "-")
	if err != nil {
		return nil, nil, err
	}
	if found, err = readLeaks(report); err != nil {
		return nil, nil, err
	}
	said := messages.buffer.String()
	skipped = skippedLine.FindAllStringSubmatch(said, -1)
	if messages.full || len(skipped) < strings.Count(said, "\n") { // it says something else, which could quote a secret
		return found, nil, fmt.Errorf("%s could not read all files; run it by hand to see why", Gitleaks)
	}
	return found, skipped, nil
}

// Leaks runs Gitleaks and returns what it finds in certain files, with the
// columns. It fails when Gitleaks could not read one of them.
func (s *Scanner) Leaks(ctx context.Context, dir string, files []string) ([]Leak, error) {
	found, skipped, err := s.leaks(ctx, dir)
	if err != nil {
		return nil, err
	}
	for _, line := range skipped {
		name := skippedPath(line)
		if slices.ContainsFunc(files, func(file string) bool { return file == name || strings.HasPrefix(file, name+"/") }) {
			return nil, fmt.Errorf("%s could not read %s", Gitleaks, name)
		}
	}
	return slices.DeleteFunc(found, func(leak Leak) bool { return !slices.Contains(files, leak.File) }), nil
}

// GitleaksSettings are the files in which a project tells Gitleaks what is fine.
var GitleaksSettings = []string{".gitleaks.toml", ".gitleaksignore"}

// SecretsInHistory runs Gitleaks on the commits of a clone, except for those that
// can be reached from a reference below read. What it finds has a commit, also
// when the current files still have the secret.
func (s *Scanner) SecretsInHistory(ctx context.Context, clone, read string) ([]model.Weakness, error) {
	messages := &limited{}
	report, err := s.offline(ctx, Gitleaks, clone, messages, nil,
		"git", checkout, "--log-opts=--full-history --all --diff-filter=tuxdb --not --glob="+read+"*",
		"--redact=100", "--no-banner", "--log-level", "error", "--exit-code", "0", "--report-format", "json", "--report-path", "-")
	if err != nil {
		return nil, err
	}
	// It ends well when Git fails, and only says so.
	if messages.full || messages.buffer.Len() > 0 {
		return nil, fmt.Errorf("%s could not read all commits; run it by hand to see why", Gitleaks)
	}
	leaks, err := readLeaks(report)
	return weaknesses(leaks), err
}

// Leak is an entry in the report of Gitleaks, without the fields that would hold
// the secret.
type Leak struct {
	Rule   string `json:"RuleID"`
	File   string `json:"File"`
	Line   int    `json:"StartLine"`
	End    int    `json:"EndLine"`
	Commit string `json:"Commit"`
	// From and To are columns. They can be off by one, and what is between them can
	// hold more than the secret.
	From int `json:"StartColumn"`
	To   int `json:"EndColumn"`
}

func readLeaks(report []byte) ([]Leak, error) {
	var leaks []Leak
	if json.Unmarshal(report, &leaks) != nil { // its error could quote the report
		return nil, fmt.Errorf("the report of %s could not be read", Gitleaks)
	}
	for i := range leaks {
		leaks[i].File = inside(leaks[i].File)
	}
	return leaks, nil
}

func weaknesses(leaks []Leak) []model.Weakness {
	var found []model.Weakness
	for _, leak := range leaks {
		weakness := model.Weakness{
			Tool: Gitleaks, Rule: leak.Rule, Title: "looks like a secret: " + strings.ReplaceAll(leak.Rule, "-", " "),
			File: leak.File, Line: leak.Line, Commit: leak.Commit, Severity: model.SeverityCritical,
		}
		if leak.Commit == "" { // the memory compares those with a commit, and does not save this
			weakness.End = leak.End
		}
		found = append(found, weakness)
	}
	return found
}

// audit is one entry in zizmor's report. The report also quotes the workflow,
// which this code does not read.
type audit struct {
	Rule           string `json:"ident"`
	Title          string `json:"desc"`
	URL            string `json:"url"`
	Ignored        bool   `json:"ignored"` // by a comment or a setting in the project
	Determinations struct {
		Severity string `json:"severity"`
	} `json:"determinations"`
	Locations []struct {
		Symbolic struct {
			Kind string `json:"kind"`
			Key  struct {
				Local struct {
					Path string `json:"verbatim_path"`
				} `json:"Local"`
			} `json:"key"`
		} `json:"symbolic"`
		Concrete struct {
			Location struct {
				Start struct {
					Row int `json:"row"`
				} `json:"start_point"`
			} `json:"location"`
		} `json:"concrete"`
	} `json:"locations"`
}

// weakness turns an entry into Mendwire's own form. It points to the primary
// place, or to the first one when none is marked.
func (a audit) weakness() model.Weakness {
	weakness := model.Weakness{Tool: Zizmor, Rule: a.Rule, Title: a.Title, URL: a.URL, Severity: model.SeverityLow}
	if severity, err := model.ParseSeverity(a.Determinations.Severity); err == nil && severity != model.SeverityUnknown {
		weakness.Severity = severity // "informational" counts as low
	}
	for i, location := range a.Locations {
		if i == 0 || location.Symbolic.Kind == "Primary" {
			weakness.File, weakness.Line = inside(location.Symbolic.Key.Local.Path), location.Concrete.Location.Start.Row+1
		}
	}
	return weakness
}

// refusedLine is what zizmor logs when it leaves out a workflow, because of a
// mistake in it or a key that zizmor does not know. Only the line before it always
// has the name.
var (
	refusedLine = regexp.MustCompile(`(?m)^ *WARN .*zizmor::registry::input: `)
	refusedFile = regexp.MustCompile(`(?m) registering \w+ input with key file://(.+)\n *WARN .*zizmor::registry::input: `)
)

// workflows runs zizmor on GitHub Actions workflows.
func (s *Scanner) workflows(ctx context.Context, dir string, exclude []string) ([]model.Weakness, error) {
	messages := &limited{}
	report, err := s.offline(ctx, Zizmor, dir, messages, nil, "--offline", "--no-exit-codes", "--no-progress", "--color", "never", "--verbose", "--format", "json-v1", checkout)
	said := messages.buffer.String()
	refused := unread(Zizmor, refusedFile.FindAllStringSubmatch(said, -1), exclude)
	if messages.full || len(refusedFile.FindAllString(said, -1)) < len(refusedLine.FindAllString(said, -1)) {
		refused = fmt.Errorf("%s could not read all workflows; run it by hand to see which", Zizmor)
	}
	if says(err, "no inputs collected") {
		return nil, refused // the project has no workflows, or none that zizmor can read
	}
	if err != nil {
		return nil, err
	}
	found, err := readAudits(report)
	if err != nil {
		return nil, err
	}
	return found, refused
}

// Workflows runs zizmor on certain workflows, and fails when it cannot read one of
// them. Without that, a file that it leaves out looks as if it had no problems.
func (s *Scanner) Workflows(ctx context.Context, dir string, files []string) ([]model.Weakness, error) {
	args := []string{"--offline", "--no-exit-codes", "--no-progress", "--quiet", "--format", "json-v1", "--strict-collection"}
	for _, file := range files {
		args = append(args, checkout+"/"+file)
	}
	report, err := s.offline(ctx, Zizmor, dir, nil, nil, args...)
	if err != nil {
		return nil, err
	}
	return readAudits(report)
}

func readAudits(report []byte) ([]model.Weakness, error) {
	var audits []audit
	if json.Unmarshal(report, &audits) != nil {
		return nil, fmt.Errorf("the report of %s could not be read", Zizmor)
	}
	var found []model.Weakness
	for _, entry := range audits {
		if !entry.Ignored {
			found = append(found, entry.weakness())
		}
	}
	return found, nil
}

// inside returns a path as the project knows it.
func inside(path string) string {
	return strings.TrimPrefix(strings.TrimPrefix(path, checkout), "/")
}
