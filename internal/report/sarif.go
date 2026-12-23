package report

import (
	"cmp"
	"encoding/json"
	"fmt"
	"io"

	"github.com/yezz123/mendwire/internal/model"
)

// The types below cover the part of SARIF 2.1.0 that GitHub code scanning
// reads.
type (
	sarifLog struct {
		Schema  string     `json:"$schema"`
		Version string     `json:"version"`
		Runs    []sarifRun `json:"runs"`
	}
	sarifRun struct {
		Tool        sarifTool         `json:"tool"`
		Invocations []sarifInvocation `json:"invocations"`
		Results     []sarifResult     `json:"results"`
	}
	sarifTool struct {
		Driver sarifDriver `json:"driver"`
	}
	sarifDriver struct {
		Name           string      `json:"name"`
		InformationURI string      `json:"informationUri"`
		Version        string      `json:"version"`
		Rules          []sarifRule `json:"rules"`
	}
	sarifRule struct {
		ID               string          `json:"id"`
		ShortDescription sarifText       `json:"shortDescription"`
		HelpURI          string          `json:"helpUri,omitempty"`
		Properties       sarifProperties `json:"properties"`
	}
	sarifProperties struct {
		SecuritySeverity string   `json:"security-severity"`
		Tags             []string `json:"tags"`
	}
	sarifInvocation struct {
		ExecutionSuccessful bool `json:"executionSuccessful"`
	}
	sarifResult struct {
		RuleID       string            `json:"ruleId"`
		Level        string            `json:"level"`
		Message      sarifText         `json:"message"`
		Locations    []sarifLocation   `json:"locations"`
		Fingerprints map[string]string `json:"partialFingerprints"`
	}
	sarifText struct {
		Text string `json:"text"`
	}
	sarifLocation struct {
		Physical sarifPhysical `json:"physicalLocation"`
	}
	sarifPhysical struct {
		Artifact sarifArtifact `json:"artifactLocation"`
		Region   sarifRegion   `json:"region"`
	}
	sarifArtifact struct {
		URI string `json:"uri"`
	}
	sarifRegion struct {
		StartLine int `json:"startLine"`
	}
)

// sarifLevels maps severities to a SARIF level and to the number GitHub turns
// back into a severity.
var sarifLevels = map[model.Severity]struct{ level, score string }{
	model.SeverityCritical: {"error", "9.5"},
	model.SeverityHigh:     {"error", "8.0"},
	model.SeverityMedium:   {"warning", "5.5"},
	model.SeverityLow:      {"note", "2.0"},
	model.SeverityUnknown:  {"warning", "5.5"},
}

// SARIF writes a report for GitHub code scanning.
func SARIF(w io.Writer, report Report) error {
	run := sarifRun{
		Tool: sarifTool{sarifDriver{
			Name: "Mendwire", InformationURI: "https://github.com/yezz123/mendwire", Version: report.Tool, Rules: []sarifRule{},
		}},
		Invocations: []sarifInvocation{{ExecutionSuccessful: report.Complete()}},
		Results:     []sarifResult{},
	}
	known := map[string]bool{}
	for _, finding := range report.Findings {
		advisory, component := finding.Advisory, finding.Component
		level := sarifLevels[advisory.Severity]
		if !known[advisory.ID] {
			known[advisory.ID] = true
			tags := []string{"security", "dependency"}
			if advisory.Exploited != nil {
				tags = append(tags, "known-exploited")
			}
			run.Tool.Driver.Rules = append(run.Tool.Driver.Rules, sarifRule{
				ID: advisory.ID, HelpURI: advisory.URL,
				ShortDescription: sarifText{cmp.Or(plain(advisory.Summary), advisory.ID)},
				Properties:       sarifProperties{SecuritySeverity: level.score, Tags: tags},
			})
		}
		message := fmt.Sprintf("%s is affected by %s.", component, advisory.ID)
		if finding.FixedVersion != "" {
			message += fmt.Sprintf(" Update to %s or later.", finding.FixedVersion)
		}
		run.Results = append(run.Results, sarifResult{
			RuleID: advisory.ID, Level: level.level, Message: sarifText{plain(message)},
			Locations: []sarifLocation{{sarifPhysical{
				Artifact: sarifArtifact{component.Path}, Region: sarifRegion{max(component.Line, 1)},
			}}},
			Fingerprints: map[string]string{"mendwire/v1": advisory.ID + ":" + component.Key() + ":" + component.Path},
		})
	}
	add := func(id, about, url, tag string, severity model.Severity, message, path string, line int) {
		level := sarifLevels[severity]
		if !known[id] {
			known[id] = true
			run.Tool.Driver.Rules = append(run.Tool.Driver.Rules, sarifRule{
				ID: id, HelpURI: url, ShortDescription: sarifText{cmp.Or(plain(about), id)},
				Properties: sarifProperties{SecuritySeverity: level.score, Tags: []string{"security", tag}},
			})
		}
		run.Results = append(run.Results, sarifResult{
			RuleID: id, Level: level.level, Message: sarifText{plain(message)},
			Locations:    []sarifLocation{{sarifPhysical{Artifact: sarifArtifact{path}, Region: sarifRegion{max(line, 1)}}}},
			Fingerprints: map[string]string{"mendwire/v1": fmt.Sprintf("%s:%s:%d", id, path, line)},
		})
	}
	// A secret has no rating. It counts as high, because every one fails a check.
	for _, secret := range report.Secrets {
		add("gitleaks/"+plain(secret.Rule), "A secret in the code, found by the Gitleaks rule "+secret.Rule, "", "secret", model.SeverityHigh,
			"Gitleaks found a secret here. The secret itself is not shown.", secret.Path, secret.Line)
	}
	for _, workflow := range report.Workflows {
		add("zizmor/"+plain(workflow.Rule), workflow.Description, workflow.URL, "workflow", workflow.Severity,
			fmt.Sprintf("zizmor: %s.", cmp.Or(workflow.Description, workflow.Rule)), workflow.Path, workflow.Line)
	}
	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "  ")
	return encoder.Encode(sarifLog{
		Schema: "https://json.schemastore.org/sarif-2.1.0.json", Version: "2.1.0", Runs: []sarifRun{run},
	})
}
