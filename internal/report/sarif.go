package report

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"path"
	"slices"
	"strings"

	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/scan"
)

// The types below are the part of SARIF 2.1.0 that a report needs.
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
		FullDescription  sarifText       `json:"fullDescription"`
		Help             sarifHelp       `json:"help"`
		HelpURI          string          `json:"helpUri,omitempty"`
		Properties       sarifProperties `json:"properties"`
	}
	sarifProperties struct {
		SecuritySeverity string   `json:"security-severity"`
		Tags             []string `json:"tags"`
	}
	sarifInvocation struct {
		ExecutionSuccessful bool                `json:"executionSuccessful"`
		Notifications       []sarifNotification `json:"toolExecutionNotifications,omitempty"`
	}
	sarifNotification struct {
		Level   string    `json:"level"`
		Message sarifText `json:"message"`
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
	sarifHelp struct {
		Text     string `json:"text"`
		Markdown string `json:"markdown"`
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

// maxDescription is how many characters GitHub allows in a description.
const maxDescription = 1024

// SARIF writes a report for GitHub code scanning.
func SARIF(w io.Writer, report Report) error {
	rules, results := []sarifRule{}, []sarifResult{}
	known, copies := map[string]bool{}, map[string]int{}
	for _, finding := range report.Findings {
		if id := finding.Advisory.ID; !known[id] {
			known[id] = true
			rules = append(rules, newRule(finding.Advisory))
		}
		file := path.Join(report.Folder, finding.Component.Path) // GitHub starts at the root of the repository
		hash := fingerprint(finding, file)
		copies[hash]++
		results = append(results, newResult(finding, file, fmt.Sprintf("%s:%d", hash, copies[hash])))
	}
	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "  ")
	return encoder.Encode(sarifLog{
		Schema: "https://json.schemastore.org/sarif-2.1.0.json", Version: "2.1.0",
		Runs: []sarifRun{{
			Tool: sarifTool{sarifDriver{
				Name: "Mendwire", InformationURI: "https://github.com/yezz123/mendwire", Version: report.Tool, Rules: rules,
			}},
			Invocations: []sarifInvocation{{report.Decided(), notifications(report)}},
			Results:     results,
		}},
	})
}

// newRule describes an advisory, which can have many results.
func newRule(advisory model.Advisory) sarifRule {
	tags := []string{"security", "dependency"}
	if advisory.Exploited != nil {
		tags = append(tags, "known-exploited")
	}
	description := sarifText{Shorten(cmp.Or(Plain(advisory.Summary), advisory.ID), maxDescription)}
	rule := sarifRule{
		ID: advisory.ID, ShortDescription: description, FullDescription: description, Help: help(advisory),
		Properties: sarifProperties{SecuritySeverity: sarifLevels[advisory.Severity].score, Tags: tags},
	}
	if plainAddress.MatchString(advisory.URL) {
		rule.HelpURI = advisory.URL
	}
	return rule
}

// help is what GitHub shows on the page of an alert.
func help(advisory model.Advisory) sarifHelp {
	summary := cmp.Or(Plain(advisory.Summary), advisory.ID)
	text, markdown := []string{summary, attacks(advisory)}, []string{Escape(summary), attacks(advisory)}
	for _, link := range []struct{ name, address string }{{advisory.ID, advisory.URL}, {"Zero Wire briefing", advisory.Briefing}} {
		if plainAddress.MatchString(link.address) {
			text = append(text, link.name+": "+link.address)
			markdown = append(markdown, Link(link.name, link.address))
		}
	}
	return sarifHelp{joinNonEmpty("\n", text...), joinNonEmpty("\n\n", markdown...)}
}

func newResult(finding model.Finding, file, hash string) sarifResult {
	advisory, component := finding.Advisory, finding.Component
	address := url.URL{Path: file}
	message, update := fmt.Sprintf("%s is affected by %s.", component, advisory.ID), ""
	if scan.HasUpdate(finding) {
		update = fmt.Sprintf("Update to %s or later.", finding.FixedVersion)
	}
	message = joinNonEmpty(" ", message, update, attacks(advisory))
	return sarifResult{
		RuleID: advisory.ID, Level: sarifLevels[advisory.Severity].level, Message: sarifText{Plain(message)},
		Locations: []sarifLocation{{sarifPhysical{
			Artifact: sarifArtifact{address.String()}, Region: sarifRegion{max(component.Line, 1)},
		}}},
		Fingerprints: map[string]string{"primaryLocationLineHash": hash}, // GitHub reads no other name
	}
}

// attacks is threat as a sentence.
func attacks(advisory model.Advisory) string {
	if known := threat(advisory); known != "" {
		return fmt.Sprintf("Known about attacks: %s.", known)
	}
	return ""
}

// fingerprint identifies a problem in a file. It leaves out the line, which
// moves. The version is part of it: otherwise, an alert that somebody closed for
// one version would hide another version in the same file.
func fingerprint(finding model.Finding, file string) string {
	parts := []string{finding.Advisory.ID, finding.Component.Key(), file}
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(sum[:8])
}

// notifications says what is missing in a report. A note is about a gap that
// cannot change the verdict.
func notifications(report Report) []sarifNotification {
	var all []sarifNotification
	for _, problem := range report.Problems {
		all = append(all, sarifNotification{"error", sarifText{Plain(problem)}})
	}
	for _, gap := range report.Gaps {
		level := "note"
		if slices.Contains(report.Undecided, gap) {
			level = "error"
		}
		all = append(all, sarifNotification{level, sarifText{"Not added: " + Plain(gap)}})
	}
	return all
}
