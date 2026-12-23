package source

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"math"
	"slices"
	"strings"

	"github.com/yezz123/mendwire/internal/execx"
	"github.com/yezz123/mendwire/internal/model"
)

const (
	zizmorReportName = "zizmor.json"
	// zizmorNoInputs is how zizmor ends when the project has no workflow,
	// action or Dependabot file. Its other codes are 0 for a finished check, 1
	// for a failure and 2 for wrong arguments; --no-exit-codes turns off 11 to
	// 14, which say how severe the worst finding is.
	zizmorNoInputs = 3
	// zizmorScript sends the report to a file, because zizmor only prints it.
	// Nothing from outside is put into this text.
	zizmorScript = "exec zizmor --offline --no-progress --no-exit-codes --format json-v1 " + projectMount + " > " + reportMount + "/" + zizmorReportName

	maxDescription = 300
)

// Zizmor runs zizmor in a container to find unsafe GitHub workflows in a
// project. The container has no network, cannot write to its own filesystem
// and has no capabilities. It reads the project without being able to change
// it.
type Zizmor struct {
	Runner execx.Runner
	// Image must name its content by digest. It needs /bin/sh.
	Image string
	// Env is added to the environment of docker, such as DOCKER_HOST.
	Env []string
	// Log receives what Docker printed when the image cannot be fetched. What
	// zizmor prints is not logged: a workflow can hold a password, and zizmor
	// quotes workflows.
	Log *slog.Logger

	prepared once
}

// Name implements Inspector.
func (*Zizmor) Name() string { return "zizmor" }

// Inspect implements Inspector.
func (z *Zizmor) Inspect(ctx context.Context, dir string) (Inspection, error) {
	zizmor := container{tool: "zizmor", runner: z.Runner, image: z.Image, env: z.Env, log: z.Log, private: true, nothing: zizmorNoInputs}
	if err := z.prepared.do(ctx, zizmor.pull); err != nil {
		return Inspection{}, err
	}
	data, err := zizmor.scan(ctx, dir, zizmorReportName, inspectTimeout, []string{"--entrypoint", "/bin/sh"}, "-c", zizmorScript)
	if err != nil || data == nil { // nil without an error: nothing to read
		return Inspection{}, err
	}
	workflows, err := ParseZizmor(data)
	return Inspection{Workflows: workflows}, err
}

// zizmorFinding is the part of a finding that Mendwire shows. The report also
// quotes the lines of the workflow, which are left out here.
type zizmorFinding struct {
	Ident          string `json:"ident"`
	Desc           string `json:"desc"`
	URL            string `json:"url"`
	Determinations struct {
		Confidence string `json:"confidence"`
		Severity   string `json:"severity"`
	} `json:"determinations"`
	Locations []struct {
		Symbolic struct {
			Key struct {
				Local struct {
					Path string `json:"verbatim_path"`
				} `json:"Local"`
			} `json:"key"`
			Kind string `json:"kind"`
		} `json:"symbolic"`
		Concrete struct {
			Location struct {
				Start struct {
					Row int `json:"row"` // counts from 0
				} `json:"start_point"`
			} `json:"location"`
		} `json:"concrete"`
	} `json:"locations"`
	Ignored bool `json:"ignored"`
}

// ParseZizmor reads a report that zizmor wrote with --format json-v1, for a
// project that it saw at /src. Its errors repeat nothing from the report.
func ParseZizmor(data []byte) ([]model.Workflow, error) {
	var findings []zizmorFinding
	if err := json.Unmarshal(data, &findings); err != nil {
		return nil, errors.New("the zizmor report is not the JSON that zizmor writes")
	}
	var workflows []model.Workflow
	for _, finding := range findings {
		if finding.Ignored {
			continue // a comment in the workflow accepts it
		}
		if len(finding.Locations) == 0 {
			return nil, errors.New("the zizmor report has a finding without a place")
		}
		place := finding.Locations[0]
		for _, location := range finding.Locations {
			if location.Symbolic.Kind == "Primary" {
				place = location
				break
			}
		}
		file, inside := projectPath(place.Symbolic.Key.Local.Path)
		if !inside {
			return nil, errors.New("the zizmor report names a file outside the project")
		}
		workflow := model.Workflow{
			Rule: clip(finding.Ident, maxRule), Description: clip(finding.Desc, maxDescription),
			Severity: zizmorSeverity(finding.Determinations.Severity),
			Path:     file,
		}
		if row := place.Concrete.Location.Start.Row; row >= 0 && row < math.MaxInt32 {
			workflow.Line = row + 1
		}
		if confidence := strings.ToLower(finding.Determinations.Confidence); slices.Contains([]string{"low", "medium", "high"}, confidence) {
			workflow.Confidence = confidence
		}
		if strings.HasPrefix(finding.URL, "https://") && !strings.ContainsAny(finding.URL, " \t\r\n()<>\"`") {
			workflow.URL = clip(finding.URL, maxDescription)
		}
		workflows = append(workflows, workflow)
	}
	slices.SortFunc(workflows, model.CompareWorkflows)
	return slices.Compact(workflows), nil
}

// zizmorSeverity maps zizmor's levels. Its lowest level, informational, has no
// equal here and becomes low. A level that is not known stays unknown, which
// is never treated as harmless.
func zizmorSeverity(level string) model.Severity {
	switch strings.ToLower(level) {
	case "informational", "low":
		return model.SeverityLow
	case "medium":
		return model.SeverityMedium
	case "high":
		return model.SeverityHigh
	default:
		return model.SeverityUnknown
	}
}
