package scanner

import (
	"context"
	"encoding/json"
	"fmt"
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
	Checked  []string         `json:"checked,omitempty"`
	Found    []model.Weakness `json:"found,omitempty"`
	Accepted []Accepted       `json:"accepted,omitempty"`
	Problems []string         `json:"problems,omitempty"`
}

// Accepted is a weakness that the configuration ignores.
type Accepted struct {
	model.Weakness
	Reason string `json:"reason"`
}

// Accept moves what the ignore entries cover out of the way.
func (w *Weaknesses) Accept(entries []config.Ignore, now time.Time) {
	w.Found = slices.DeleteFunc(w.Found, func(found model.Weakness) bool {
		index := slices.IndexFunc(entries, func(entry config.Ignore) bool { return entry.Covers(found, now) })
		if index >= 0 {
			w.Accepted = append(w.Accepted, Accepted{found, entries[index].Reason})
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

// secrets runs Gitleaks. It hides the secrets in its report, and this code does
// not even read the fields that would hold them.
func (s *Scanner) secrets(ctx context.Context, dir string, _ []string) ([]model.Weakness, error) {
	report, err := s.offline(ctx, Gitleaks, dir, nil, nil,
		"dir", checkout, "--redact=100", "--no-banner", "--log-level", "error", "--exit-code", "0", "--report-format", "json", "--report-path", "-")
	if err != nil {
		return nil, err
	}
	return readLeaks(report)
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
	return readLeaks(report)
}

func readLeaks(report []byte) ([]model.Weakness, error) {
	var leaks []struct {
		Rule   string `json:"RuleID"`
		File   string `json:"File"`
		Line   int    `json:"StartLine"`
		Commit string `json:"Commit"`
	}
	if json.Unmarshal(report, &leaks) != nil { // its error could quote the report
		return nil, fmt.Errorf("the report of %s could not be read", Gitleaks)
	}
	var found []model.Weakness
	for _, leak := range leaks {
		found = append(found, model.Weakness{
			Tool: Gitleaks, Rule: leak.Rule, Title: "looks like a secret: " + strings.ReplaceAll(leak.Rule, "-", " "),
			File: inside(leak.File), Line: leak.Line, Commit: leak.Commit, Severity: model.SeverityCritical,
		})
	}
	return found, nil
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

// workflows runs zizmor on GitHub Actions workflows.
func (s *Scanner) workflows(ctx context.Context, dir string, _ []string) ([]model.Weakness, error) {
	report, err := s.offline(ctx, Zizmor, dir, nil, nil, "--offline", "--no-exit-codes", "--no-progress", "--quiet", "--format", "json-v1", checkout)
	if says(err, "no inputs collected") {
		return nil, nil // the project has no workflows
	}
	if err != nil {
		return nil, err
	}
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
