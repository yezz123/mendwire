package scanner

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"

	"github.com/yezz123/mendwire/internal/model"
)

// unreadLine is what Trivy logs about a file or a chart that it leaves out. The
// line goes on with a part of the file, which this code does not read.
var unreadLine = regexp.MustCompile(`(?m)^\S+\t(?:ERROR|WARN)\t[^\t]*\t(?:module="[^"\t]*" )?file_path=("(?:[^"\\]|\\.)*")`)

// settings runs Trivy on files that describe servers and clouds, such as those
// of Terraform and Kubernetes. Its checks are a part of its image.
func (s *Scanner) settings(ctx context.Context, dir string, exclude []string) ([]model.Weakness, error) {
	messages := &limited{}
	report, err := s.offline(ctx, Trivy, dir, messages, nil,
		"config", "--cache-dir", "/tmp/trivy", "--skip-check-update", "--skip-version-check", "--disable-telemetry",
		"--config", "", "--ignorefile", "", "--format", "json", checkout)
	if err != nil {
		return nil, err
	}
	// The report also quotes the files, and this code does not read that.
	var parsed struct {
		Version int `json:"SchemaVersion"`
		Results []struct {
			File     string `json:"Target"`
			Settings []struct {
				Rule     string `json:"ID"`
				Title    string `json:"Title"`
				Severity string `json:"Severity"`
				URL      string `json:"PrimaryURL"`
				Status   string `json:"Status"`
				Cause    struct {
					Line int `json:"StartLine"`
				} `json:"CauseMetadata"`
			} `json:"Misconfigurations"`
		} `json:"Results"`
	}
	if json.Unmarshal(report, &parsed) != nil || parsed.Version != 2 {
		return nil, fmt.Errorf("the report of %s could not be read", Trivy)
	}
	var found []model.Weakness
	for _, result := range parsed.Results {
		for _, setting := range result.Settings {
			if setting.Status != "FAIL" {
				continue
			}
			severity, err := model.ParseSeverity(setting.Severity)
			if err != nil {
				return nil, fmt.Errorf("the report of %s could not be read", Trivy)
			}
			found = append(found, model.Weakness{
				Tool: Trivy, Rule: setting.Rule, Title: setting.Title, URL: setting.URL,
				File: inside(result.File), Line: setting.Cause.Line, Severity: severity,
			})
		}
	}
	if messages.full {
		return found, fmt.Errorf("%s left out too many files to name them; run it by hand to see which", Trivy)
	}
	return found, unread(Trivy, unreadLine.FindAllStringSubmatch(messages.buffer.String(), -1), exclude)
}
