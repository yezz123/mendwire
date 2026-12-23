package source

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"slices"
	"time"

	"github.com/yezz123/mendwire/internal/execx"
	"github.com/yezz123/mendwire/internal/model"
)

const (
	inspectTimeout     = 10 * time.Minute
	gitleaksReportName = "gitleaks.json"
	// maxRule bounds the name of a rule, which a file in the project can
	// choose.
	maxRule = 100
)

// Gitleaks runs Gitleaks in a container to find passwords and keys in the
// files of a project. The container has no network, cannot write to its own
// filesystem and has no capabilities. It reads the project without being able
// to change it.
//
// A secret never leaves this type. Gitleaks is told to hide every secret, its
// report is read without the fields that could hold one, and what it prints is
// not logged.
type Gitleaks struct {
	Runner execx.Runner
	// Image must name its content by digest.
	Image string
	// Env is added to the environment of docker, such as DOCKER_HOST.
	Env []string
	// Log receives what Docker printed when the image cannot be fetched.
	Log *slog.Logger

	prepared once
}

// Name implements Inspector.
func (*Gitleaks) Name() string { return "gitleaks" }

// Inspect implements Inspector.
func (g *Gitleaks) Inspect(ctx context.Context, dir string) (Inspection, error) {
	gitleaks := container{tool: "Gitleaks", runner: g.Runner, image: g.Image, env: g.Env, log: g.Log, private: true}
	if err := g.prepared.do(ctx, gitleaks.pull); err != nil {
		return Inspection{}, err
	}
	// Gitleaks ends with 1 for a failure and, by default, for a secret too.
	// With --exit-code 0 only a failure is left.
	data, err := gitleaks.scan(ctx, dir, gitleaksReportName, inspectTimeout, nil,
		"dir", projectMount, "--redact=100", "--no-banner", "--no-color", "--exit-code", "0",
		"--report-format", "json", "--report-path", reportMount+"/"+gitleaksReportName)
	if err != nil {
		return Inspection{}, err
	}
	secrets, err := ParseGitleaks(data)
	return Inspection{Secrets: secrets}, err
}

// gitleaksFinding is the part of a finding that is safe to read. The report
// also has Secret, Match and Line. They are left out here on purpose, so that
// a secret is dropped while the report is read, even when Gitleaks failed to
// hide it.
type gitleaksFinding struct {
	RuleID    string `json:"RuleID"`
	File      string `json:"File"`
	StartLine int    `json:"StartLine"`
}

// ParseGitleaks reads a report that Gitleaks wrote with --report-format json,
// for a project that it saw at /src. Its errors repeat nothing from the report.
func ParseGitleaks(data []byte) ([]model.Secret, error) {
	var findings []gitleaksFinding
	if err := json.Unmarshal(data, &findings); err != nil {
		return nil, errors.New("the Gitleaks report is not the JSON that Gitleaks writes")
	}
	var secrets []model.Secret
	for _, finding := range findings {
		file, inside := projectPath(finding.File)
		if !inside {
			return nil, errors.New("the Gitleaks report names a file outside the project")
		}
		secrets = append(secrets, model.Secret{Rule: clip(finding.RuleID, maxRule), Path: file, Line: max(finding.StartLine, 0)})
	}
	slices.SortFunc(secrets, model.CompareSecrets)
	return slices.Compact(secrets), nil
}

// clip shortens a text that somebody else chose to at most limit characters.
func clip(text string, limit int) string {
	if runes := []rune(text); len(runes) > limit {
		return string(runes[:limit])
	}
	return text
}
