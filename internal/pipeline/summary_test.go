package pipeline

import (
	"bytes"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/fix"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/plan"
	"github.com/yezz123/mendwire/internal/scan"
	"github.com/yezz123/mendwire/internal/scanner"
	"github.com/yezz123/mendwire/internal/triage"
	"github.com/yezz123/mendwire/internal/workflow"
)

// vulnerable is a finding in version 1.0.0 of a package.
func vulnerable(name string, severity model.Severity, fixed string) model.Finding {
	return model.Finding{
		Component:    model.Component{Kind: model.KindPackage, Ecosystem: "npm", Name: name, Version: "1.0.0", Path: "package-lock.json"},
		FixedVersion: fixed,
		Advisory:     model.Advisory{ID: "CVE-" + name, URL: "https://osv.dev/CVE-" + name, Severity: severity},
	}
}

// updated is the result of an update of a package to version 2.0.0.
func updated(name string, status fix.Status, tests bundle.Tests) bundle.Fix {
	plan := fix.Plans([]model.Finding{vulnerable(name, model.SeverityHigh, "2.0.0")})[0]
	return bundle.Fix{Plan: plan, Outcome: fix.Outcome{Status: status, Installed: []string{"2.0.0"}}, Tests: tests, Patch: "0123456789abcdef.patch"}
}

// testdata/summary.md is the page for a run in which everything happens that a
// summary can tell.
func TestSummary(t *testing.T) {
	t.Parallel()
	passed := bundle.Tests{Before: bundle.TestsPassed, After: bundle.TestsPassed}
	broken := bundle.Tests{Before: bundle.TestsPassed, After: bundle.TestsFailed}

	plain := updated("plain", fix.StatusFixed, passed)
	adapted := updated("adapted", fix.StatusFixed, passed)
	adapted.Agent = &bundle.Agent{Attempts: 1, CostUSD: 0.5, Changed: true, Summary: "Moved to the new API."}
	vendored := updated("vendored", fix.StatusFixed, passed)
	vendored.Outcome.Detail, vendored.Agent = "api$ go mod vendor: go: exit status 1\nand its output", &bundle.Agent{Attempts: 1, Changed: true}
	unsolved := updated("unsolved", fix.StatusPartial, broken)
	unsolved.Outcome.Detail = "web/go.mod: a replace line sets the version"
	unsolved.Agent = &bundle.Agent{Attempts: 1, CostUSD: 0.25, Error: "the model is overloaded"}
	untested := updated("untested", fix.StatusFixed, bundle.Tests{Before: bundle.TestsFailed, After: bundle.TestsFailed})
	stuck := updated("stuck", fix.StatusFailed, bundle.Tests{Before: bundle.TestsPassed, After: bundle.TestsSkipped})
	stuck.Patch, stuck.Outcome.Installed, stuck.Outcome.Detail = "", []string{"1.0.0"}, "still vulnerable: 1.0.0\nand the output of a tool"
	open := bundle.Fix{Plan: updated("open", "", passed).Plan, Skipped: "a pull request is open"}
	avoided := updated("avoided", fix.StatusWorkaround, passed)
	avoided.Plan.Workaround, avoided.Outcome.Installed, avoided.Agent = true, nil, &bundle.Agent{Attempts: 1, CostUSD: 0.25}
	fixes := []bundle.Fix{plain, adapted, vendored, unsolved, untested, stuck, open, avoided}

	findings := []model.Finding{vulnerable("no-update", model.SeverityCritical, "")}
	for _, item := range fixes {
		findings = append(findings, item.Plan.Findings...)
	}
	guarded := vulnerable("plain", model.SeverityHigh, "2.0.0") // the update does not reach this file
	guarded.Component.Path = ".github/actions/scan/package-lock.json"
	findings = append(findings, guarded)
	urgent := vulnerable("urgent", model.SeverityLow, "2.0.0")
	urgent.Advisory.Briefing = "https://zw.test/1"
	secret := model.Weakness{Tool: scanner.Gitleaks, Rule: "private-key", Title: "looks like a secret: private key", File: "deploy.sh", Line: 3, Severity: model.SeverityCritical}

	start := time.Date(2026, 12, 23, 9, 0, 0, 0, time.UTC)
	results := bundle.Bundle{StartedAt: start, FinishedAt: start.Add(83400 * time.Millisecond), Repositories: []bundle.Repository{
		{Name: "acme/gone", Error: "clone https://github.com/acme/gone: git: exit status 128"},
		{Name: "acme/web", Scan: scan.Result{Findings: findings, Gaps: []string{"epss: 404 Not Found"}}, Fixes: fixes, Postponed: 2},
		{
			Name: "acme/api", Commit: strings.Repeat("a", 40),
			Scan: scan.Result{Findings: []model.Finding{
				urgent, vulnerable("asked", model.SeverityMedium, "2.0.0"), vulnerable("no-update", model.SeverityHigh, ""), vulnerable("unrated", model.SeverityUnknown, "2.0.0"),
				vulnerable("in-use", model.SeverityMedium, ""),
			}},
			Judged: triage.Judged{CostUSD: 0.1, Waiting: 1, Problems: []string{"old.py: the agent must not read this file"}, Judgements: []triage.Judgement{
				{Rule: "opengrep/a", File: "shop.py", Line: 5, Verdict: triage.Real, Reason: "It comes from the address."},
			}},
			Triage: triage.Result{CostUSD: 0.05, Waiting: 2, Problems: []string{"the agent ran out of time"}, Answers: []triage.Answer{
				{Vulnerability: "CVE-asked", Ecosystem: "npm", Package: "asked", Verdict: triage.NotAffected, Reason: "Nothing calls it."},
				{Vulnerability: "CVE-in-use", Ecosystem: "npm", Package: "in-use", Verdict: triage.Affected, Reach: triage.ReachEasy, Reason: "Every request calls it."},
			}},
			Weaknesses: scanner.Weaknesses{
				Found:    []model.Weakness{secret, {Tool: scanner.Opengrep, Rule: "a", Title: "SQL", File: "shop.py", Line: 5, Severity: model.SeverityHigh}},
				Problems: []string{"zizmor could not run: exit status 1"},
				Notices:  []model.Notice{{Title: "Opengrep could not follow all input", Detail: "Each file was still checked."}},
			},
		},
		{
			Name: "acme/workflows", Commit: strings.Repeat("c", 40),
			Workflows: bundle.Workflows{
				Changes: []bundle.WorkflowChange{{File: ".github/workflows/ci.yml", Problems: []workflow.Problem{{Rule: workflow.Unpinned, Line: 8}, {Rule: workflow.Credentials, Line: 8}}}},
				Left:    []bundle.WorkflowLeft{{Rule: workflow.Permissions, Line: 1, File: ".github/workflows/release.yml", Reason: "the workflow uses its token"}},
			},
		},
		{
			Name: "acme/incomplete", Commit: strings.Repeat("b", 40), Error: "the scan is incomplete, so no updates were made: osv: 503",
			Scan:       scan.Result{Findings: []model.Finding{vulnerable("known", model.SeverityHigh, "2.0.0")}, Problems: []string{"osv: 503"}},
			Weaknesses: scanner.Weaknesses{Found: []model.Weakness{secret}, Problems: []string{"zizmor could not run: exit status 1"}},
		},
		{Name: "acme/waiting", Triage: triage.Result{Waiting: 1}},
		{Name: "acme/clean"},
	}}

	job := func(repository string, kind plan.Kind, part plan.Part) plan.Job {
		return plan.Job{Repository: repository, Kind: kind, Part: part}
	}
	results.Plan = &plan.Record{
		Model: "maker/lead", CostUSD: 0.12, Changes: 1, Began: start.AddDate(0, 0, -1),
		Why:  "The shop is open to everybody, see https://evil.test.",
		Note: "The lead could choose from 150 jobs. The other 3 kept the usual order.",
		Steps: []plan.Step{
			{Job: job("acme/web", plan.Questions, plan.Attacked), By: plan.ByRule, State: plan.Finished, CostUSD: 0.2, Result: "affected: 1"},
			{Job: job("acme/api", plan.Questions, plan.Serious), By: plan.ByLead, State: plan.Finished, CostUSD: 0.05, LimitUSD: 1, Result: "affected: 1, no answer: 2", Why: "Everybody can reach it."},
			{Job: job("acme/web", plan.Updates, ""), By: plan.ByUsual, State: plan.Stopped},
			{Job: job("acme/api", plan.Code, plan.Rest), By: plan.ByLead, State: plan.LeftOut, Why: "Only | staff can reach it."},
		},
	}
	cfg := config.Default()
	cfg.Mode, cfg.Triage.Mode = config.ModePullRequest, config.TriageLead
	var got bytes.Buffer
	if err := Summary(&got, cfg, results); err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile("testdata/summary.md")
	if err != nil {
		t.Fatal(err)
	}
	if got.String() != string(want) {
		t.Errorf("the page differs from testdata/summary.md:\n%s", got.String())
	}
}

// One version for both would be a new major version for one of them.
func TestUpdateOfTwoReleaseLinesInTheSummary(t *testing.T) {
	t.Parallel()
	older, newer := vulnerable("base", model.SeverityHigh, "1.2.0"), vulnerable("base", model.SeverityHigh, "2.3.0")
	newer.Component.Version = "2.0.0"
	plan := fix.Plans([]model.Finding{newer, older})[0]
	for name, item := range map[string]bundle.Fix{
		"failed":  {Plan: plan, Outcome: fix.Outcome{Status: fix.StatusFailed, Installed: []string{"1.0.0", "2.0.0"}}},
		"skipped": {Plan: plan, Skipped: "a pull request is open"},
	} {
		if got := updateRow(item); !strings.HasPrefix(got, "| `base` | `1.2.0, 2.3.0` | ") {
			t.Errorf("%s: %s", name, got)
		}
	}
}
