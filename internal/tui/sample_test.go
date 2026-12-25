package tui

import (
	"context"
	"fmt"
	"io"
	"math"
	"testing"
	"time"

	"github.com/yezz123/mendwire/internal/access"
	"github.com/yezz123/mendwire/internal/dashboard"
	"github.com/yezz123/mendwire/internal/journal"
	"github.com/yezz123/mendwire/internal/llm"
	data "github.com/yezz123/mendwire/internal/model" // the screen here is called model
	"github.com/yezz123/mendwire/internal/scanner"
	"github.com/yezz123/mendwire/internal/steer"
)

// The data is invented, like that of dashboard/sample.ts.

var noon = time.Date(2026, 11, 18, 12, 0, 0, 0, time.Local)

func before(minutes float64) time.Time {
	return noon.Add(-time.Duration(minutes * float64(time.Minute)))
}

func total(turns, input, cached, output int, cost float64) journal.Total {
	return journal.Total{Turns: turns, Usage: llm.Usage{Input: input, Cached: cached, Output: output}, CostUSD: cost}
}

func agentState(name string, total journal.Total, tools int, seen float64, last string) journal.AgentState {
	return journal.AgentState{Name: name, Total: total, Tools: tools, Last: last, Seen: before(seen)}
}

const (
	large = "gateway/example-large"
	small = "gateway/example-small"
	local = "local/example-coder"
)

func sampleRuns() []journal.Run {
	team := journal.WorkState{
		Work: 1, Kind: "triage-vulnerability", Repository: "acme/shop", Subject: "tiny-router", Model: large, Runs: "team", BudgetUSD: 1.5,
		State: journal.Running, Started: before(3.4), Total: total(31, 214_300, 151_200, 9_840, 0.62), Maps: journal.Maps{Answers: 14, Failed: 1, Characters: 18_400},
		Agents: []journal.AgentState{
			agentState("lead", total(6, 38_100, 24_000, 2_310, 0.14), 4, 1.1, "graph_outline"),
			agentState("investigate", total(15, 121_700, 92_400, 4_620, 0.31), 38, 0.05, "read_file"),
			agentState("verify", total(7, 41_200, 28_300, 1_960, 0.12), 12, 0.6, "search"),
			agentState("judge", total(3, 13_300, 6_500, 950, 0.05), 0, 2.2, ""),
		},
	}
	one := func(work int, kind, repository, subject, model string, state journal.State, from, to float64, problem string, sum journal.Total) journal.WorkState {
		return journal.WorkState{
			Work: work, Kind: kind, Repository: repository, Subject: subject, Model: model, Runs: "agent", BudgetUSD: 2,
			State: state, Started: before(from), Ended: before(to), Error: problem, Total: sum, Agents: []journal.AgentState{agentState("agent", sum, 40, to, "run_tests")},
		}
	}
	log := func(minutes float64, level, message string, values ...string) journal.LogLine {
		line := journal.LogLine{Time: before(minutes), Level: level, Message: message}
		for i := 0; i < len(values); i += 2 {
			line.Values = append(line.Values, journal.Value{Name: values[i], Text: values[i+1]})
		}
		return line
	}
	start := func(command, project string) journal.Start {
		return journal.Start{Command: command, Version: "0.4.0", Project: project}
	}
	runs := []journal.Run{
		{
			ID: "r1", Start: start("run", ""), State: journal.Running, Started: before(6), Total: team.Total, Works: []journal.WorkState{team},
			Repositories: []journal.Repository{{Name: "acme/web", Findings: 4, Urgent: 1, Updates: 1, Seconds: 74}},
			Logs: []journal.LogLine{
				log(5.9, "INFO", "checking a repository", "repository", "acme/web"),
				log(3.5, "WARN", "the map could not be drawn, so the agent reads the files", "repository", "acme/web"),
				log(0.4, "INFO", "asking about a vulnerability", "repository", "acme/shop", "package", "tiny-router"),
			},
		},
		{
			ID: "r2", Start: start("publish", ""), State: journal.Finished, Started: before(58), Ended: before(57),
			Pulls: []journal.Pull{{Repository: "acme/shop", Package: "tiny-router", Status: "created"}, {Repository: "acme/billing", Package: "yaml-lite", Status: "created"}},
			Logs:  []journal.LogLine{log(57.2, "INFO", "opened a pull request", "repository", "acme/shop", "package", "tiny-router")},
		},
		{
			ID: "r3", Start: start("run", ""), State: journal.Finished, Started: before(96), Ended: before(75), Total: total(82, 652_000, 489_000, 34_900, 1.92),
			Repositories: []journal.Repository{
				{Name: "acme/shop", Findings: 12, Urgent: 2, Updates: 1, Later: 1, Seconds: 512, Weaknesses: 3, Looked: []string{scanner.Gitleaks, scanner.GitleaksHistory, scanner.Trivy}},
				{Name: "acme/billing", Findings: 5, Urgent: 1, Updates: 1, Waiting: 2, Seconds: 405},
				{Name: "acme/legacy", Seconds: 3, Error: "the repository has no lockfile that Mendwire can read"},
			},
			Weaknesses: []journal.Weakness{
				{Repository: "acme/shop", Tool: scanner.Gitleaks, Rule: "generic-api-key", Title: "looks like a secret: generic api key", File: "config/settings.py", Line: 12, Severity: data.SeverityCritical},
				{Repository: "acme/shop", Tool: scanner.Gitleaks, Rule: "private-key", Title: "looks like a secret: private key", File: "deploy/old.pem", Line: 1, Severity: data.SeverityCritical, Commit: "3f1c2ab90d7e4c55b1a6f0e2d8c94b7a61e0f3d2"},
				{Repository: "acme/shop", Tool: scanner.Trivy, Rule: "AWS-0107", Title: "Security groups should not allow unrestricted ingress to SSH or RDP from any IP address", File: "infra/network.tf", Line: 31, Severity: data.SeverityMedium, URL: "https://avd.aquasec.com/misconfig/aws-0107"},
			},
			Answers: []journal.Answer{
				{Repository: "acme/shop", Vulnerability: "GHSA-0000-aaaa-1111", Package: "tiny-router", Versions: []string{"2.1.0"}, Verdict: "affected", Reach: "easy", Priority: "critical", Reason: "The shop gives the path of each request to match(), without a limit on its length.", Proof: []string{"src/server.ts:41"}},
				{Repository: "acme/billing", Vulnerability: "GHSA-0000-bbbb-2222", Package: "yaml-lite", Versions: []string{"1.4.2"}, Verdict: "affected", Reach: "hard", Priority: "medium", Reason: "Only the import of old invoices reads YAML, and only staff can start it.", Proof: []string{"billing/import.py:88"}},
				{Repository: "acme/shop", Vulnerability: "GHSA-0000-cccc-3333", Package: "image-size", Versions: []string{"0.9.0"}, Verdict: "not sure", Reach: "unknown", Priority: "medium", Reason: "A plugin may call it, and the plugin is not in this repository."},
				{Repository: "acme/web", Vulnerability: "GHSA-0000-dddd-4444", Package: "dev-reload", Versions: []string{"3.0.1"}, Verdict: "not affected", Priority: "low", Reason: "It is only used while developing, and never starts in production.", Proof: []string{"package.json:31"}},
			},
			Updates: []journal.Update{
				{Repository: "acme/shop", Package: "tiny-router", Ecosystem: "npm", From: "2.1.0", To: "2.1.4", Status: "fixed", TestsBefore: "passed", TestsAfter: "passed", Ready: true},
				{Repository: "acme/web", Package: "old-parser", Ecosystem: "npm", From: "0.3.0", To: "1.0.0", Status: "fixed", TestsBefore: "passed", TestsAfter: "failed", Ready: true, Agent: true, Reason: "the update breaks the project's tests"},
			},
			Works: []journal.WorkState{
				one(1, "repair-update", "acme/web", "old-parser", large, journal.Failed, 84, 78, "the tests still fail after 3 attempts", total(44, 390_000, 301_000, 21_000, 1.18)),
				one(2, "repair-update", "acme/billing", "yaml-lite", large, journal.Finished, 92, 85, "", total(26, 201_000, 148_000, 11_000, 0.66)),
				one(3, "triage-vulnerability", "acme/billing", "yaml-lite", small, journal.Finished, 95, 93, "", total(12, 61_000, 40_000, 2_900, 0.08)),
			},
			Logs: []journal.LogLine{
				log(95.8, "ERROR", "the repository has no lockfile that Mendwire can read", "repository", "acme/legacy"),
				log(78, "WARN", "the agent could not repair the update", "repository", "acme/web", "package", "old-parser", "attempts", "3"),
			},
		},
		{
			ID: "r4", Start: start("check", "acme-web"), State: journal.Finished, Started: before(320), Ended: before(319.6),
			Repositories: []journal.Repository{{Name: "acme-web", Findings: 4, Urgent: 1, Seconds: 22, Folder: "~/work/acme-web", Weaknesses: 1, Looked: []string{scanner.Zizmor}}},
			Weaknesses: []journal.Weakness{
				{Repository: "acme-web", Tool: scanner.Zizmor, Rule: "template-injection", Title: "code injection via template expansion", File: ".github/workflows/release.yml", Line: 24, Severity: data.SeverityHigh, URL: "https://docs.zizmor.sh/audits/#template-injection"},
			},
		},
	}
	for day := 1; day < 40; day++ {
		busy := 0.7 + 0.5*math.Abs(math.Sin(float64(day)*1.7))
		some := func(cost float64, tokens int) journal.Total {
			tokens = int(float64(tokens) * busy)
			return total(int(60*busy), tokens, tokens*68/100, tokens/20, cost*busy)
		}
		at := float64(day) * 24 * 60
		run := journal.Run{
			ID: fmt.Sprintf("day%d", day), Start: start("run", ""), State: journal.Finished, Started: before(at), Ended: before(at - 24),
			Works: []journal.WorkState{
				one(1, "repair-update", "acme/web", "old-parser", large, journal.Finished, at-1, at-9, "", some(1.9, 620_000)),
				one(2, "triage-vulnerability", "acme/shop", "tiny-router", small, journal.Finished, at-9, at-15, "", some(0.6, 910_000)),
			},
		}
		if day < 12 {
			run.Works = append(run.Works, one(3, "triage-vulnerability", "acme/shop", "image-size", local, journal.Finished, at-15, at-20, "", some(0, 480_000)))
		}
		runs = append(runs, run)
	}
	return runs
}

func sampleHub() dashboard.Hub {
	const link = "https://github.com/yezz123/mendwire"
	return dashboard.Hub{
		Checked: before(0.3), Repositories: 4,
		Pulls: []dashboard.Pull{
			{Repository: "acme/shop", Number: 412, Title: "Update tiny-router to 2.1.4", URL: link, Checks: dashboard.ChecksPassed, Created: before(57)},
			{Repository: "acme/billing", Number: 87, Title: "Update yaml-lite to 2.0.0", URL: link, Checks: dashboard.ChecksRunning, Created: before(57)},
			{Repository: "acme/web", Number: 233, Title: "Update old-parser to 1.0.0", URL: link, Draft: true, Checks: dashboard.ChecksFailed, Created: before(4_100)},
		},
		Workflows: []dashboard.Workflow{{Repository: "acme/security", Name: "Mendwire", Title: "Daily check", Event: "schedule", State: dashboard.ChecksPassed, URL: link, Started: before(410), Ended: before(382)}},
		Issues:    []dashboard.Issue{{Repository: "acme/security", Number: 19, Title: "tiny-router: GHSA-0000-aaaa-1111 affects acme/shop", URL: link, Created: before(1_800)}},
	}
}

func sampleItems() []access.Item {
	return []access.Item{
		{Group: access.OnGitHub, Name: "gh", State: access.Ready, Text: "logged in as acme-dev"},
		{Group: access.Repositories, Name: "acme/shop", State: access.Ready, Text: "pull requests come from the login of gh"},
		{Group: access.Repositories, Name: "acme/legacy", State: access.Missing, Text: "acme-dev cannot write to it", Fix: "Ask an owner of acme for the right to push", Link: "https://github.com/yezz123/mendwire"},
		{Group: access.Models, Name: "EXAMPLE_API_KEY", State: access.Ready, Text: "set, for triage and repairs"},
		{Group: access.Programs, Name: "docker", State: access.Ready, Text: "running"},
		{Group: access.Programs, Name: "graphify", State: access.Optional, Text: "not installed, and only needed for the map of the code"},
	}
}

func sampleCommands() []Command {
	return []Command{
		{Args: []string{"check"}, Group: "This folder", Sign: "◎", Name: "Check", About: "Look for known vulnerabilities in this folder."},
		{Args: []string{"fix"}, Group: "This folder", Sign: "◆", Name: "Update", About: "Update what is vulnerable, with the project's own package manager.", Asks: "This changes files in this folder."},
		{Args: []string{"run"}, Group: "The repositories in mendwire.yml", Sign: "▸", Name: "Run", About: "Check every repository, and prepare tested updates.", Asks: "This runs tests."},
		{Args: []string{"digest"}, Group: "The repositories in mendwire.yml", Sign: "≡", Name: "Summary of the week", About: "Print what is open, late and solved.", Missing: "It needs tracker.repository in mendwire.yml"},
		{Args: []string{"models"}, Group: "Set up", Sign: "○", Name: "Models", About: "List the models that the agents can use, and what they cost."},
	}
}

// sample returns a screen with invented data.
func sample(t *testing.T, width, height int) *model {
	t.Helper()
	m := newModel(t.Context(), Options{
		Source: source(t), Version: "0.4.0", Place: "~/acme/security", Config: "mendwire.yml", Journal: Journal{On: true}, Commands: sampleCommands(),
		Start: func(context.Context, []string, io.Writer, *steer.Control) int { return 0 },
		Serve: func(context.Context) (Page, error) { return Page{}, nil },
		Open:  func(context.Context, string) {},
	})
	m.now, m.width, m.height = noon, width, height
	m.hasRead(hasRead{runs: sampleRuns()})
	m.Update(hasAsked{sampleItems(), sampleHub()})
	return m
}
