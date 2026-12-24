package publish

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/fix"
	"github.com/yezz123/mendwire/internal/github"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/proposal"
)

func vulnerability(id, component string) model.Finding {
	return model.Finding{
		Component:    model.Component{Kind: model.KindPackage, Ecosystem: "npm", Name: component, Version: "1.0.0", Path: "web/package-lock.json"},
		Advisory:     model.Advisory{ID: id, Summary: "Bad", URL: "https://osv.dev/" + id, Severity: model.SeverityHigh},
		FixedVersion: "1.0.1",
	}
}

func TestBodySaysWhatToDecide(t *testing.T) {
	t.Parallel()
	ui, helper := vulnerability("CVE-1", "ui"), vulnerability("CVE-2", "helper")
	var many []model.Finding
	for i := range maxListed + 2 {
		many = append(many, vulnerability(fmt.Sprintf("CVE-%d", 100+i), "ui"))
	}
	tests := []struct {
		name          string
		change        func(*bundle.Fix)
		want, missing []string
	}{
		{"all is well", func(*bundle.Fix) {}, []string{
			"Updates `ui` from `1.0.0` to `1.0.1` to fix 1 known vulnerability.\n", "Tests pass with this update.\n",
			"| [CVE-1](https://osv.dev/CVE-1) Bad | high | `1.0.0` | `1.0.1` |\n",
		}, []string{"without", "major version", "Not everything", "brings in", "more.", "<details>"}},
		{"a place is left", func(item *bundle.Fix) {
			item.Outcome.Remaining, item.Outcome.Detail = []model.Finding{ui, ui}, "web$ npm update ui: npm: exit status 1\nnpm error code ETARGET\n"
		}, []string{
			"\n**Not everything is fixed.** Still affected: `ui@1.0.0 in web/package-lock.json`.\n",
			"\n<details><summary>What went wrong</summary>\n\n```text\nweb$ npm update ui: npm: exit status 1\nnpm error code ETARGET\n```\n",
		}, []string{"Something failed"}},
		{"the last command failed", func(item *bundle.Fix) {
			item.Outcome.Detail = "go mod vendor: go: exit status 1\ngo: this is why"
		}, []string{
			"\n**Something failed after the update:** `go mod vendor: go: exit status 1`.\n",
			"\n<details><summary>What went wrong</summary>\n\n```text\ngo mod vendor: go: exit status 1\ngo: this is why\n```\n",
		}, []string{"Not everything"}},
		{"something new", func(item *bundle.Fix) { item.Outcome.Introduced = []model.Finding{helper} }, []string{
			"\n**The update brings in other known vulnerabilities:** [CVE-2](https://osv.dev/CVE-2) in `helper@1.0.0`.\n",
		}, nil},
		{"a long summary", func(item *bundle.Fix) {
			item.Outcome.Resolved[0].Advisory.Summary = strings.Repeat("a", 70_000)
		}, []string{strings.Repeat("a", maxSummary-1) + "… | high |"}, []string{strings.Repeat("a", maxSummary)}},
		{"many vulnerabilities", func(item *bundle.Fix) { item.Outcome.Resolved = many }, []string{
			"to fix 32 known vulnerabilities.\n", "[CVE-129]", "\nand 2 more.\n",
		}, []string{"[CVE-130]"}},
		{"tests that failed before", func(item *bundle.Fix) {
			item.Tests = bundle.Tests{Before: bundle.TestsFailed, After: bundle.TestsFailed}
		}, []string{"**Tests fail, but they also fail without this update.** So they say nothing about it.\n"}, []string{"draft"}},
		{"tests that work again", func(item *bundle.Fix) { item.Tests.Before = bundle.TestsFailed }, []string{
			"Tests pass with this update. They failed without it.\n",
		}, nil},
		{"no tests", func(item *bundle.Fix) { item.Tests = bundle.Tests{} }, []string{"**No tests were run.**"}, nil},
		{"a second attempt that failed", func(item *bundle.Fix) {
			item.Agent = &bundle.Agent{Attempts: 2, Changed: true, Summary: "Moved to the new mode.", Error: "out of budget"}
		}, []string{"### Changes made by the agent\n", "> Moved to the new mode.\n"}, []string{"out of budget"}},
		{"an agent that changed nothing", func(item *bundle.Fix) {
			item.Agent = &bundle.Agent{Attempts: 1, Summary: "I found nothing."}
		}, nil, []string{"agent", "I found nothing."}},
		{"a long output", func(item *bundle.Fix) {
			item.Tests.After, item.Tests.Output = bundle.TestsFailed, "the start\n"+strings.Repeat("x", maxOutput)+"\nthe end\n"
		}, []string{"**Tests fail with this update** and pass without it.\n", "x\nthe end\n```\n"}, []string{"the start", "draft"}},
		{"an output with words for GitHub", func(item *bundle.Fix) {
			item.Tests.After, item.Tests.Output = bundle.TestsFailed, "ok 1 - fixes #7\nrelease [skip ci]\n"
		}, []string{"fixes #\u200b7\nrelease [\u200bskip ci]\n"}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			item := bundle.Fix{
				Plan:    fix.Plans([]model.Finding{ui})[0],
				Outcome: fix.Outcome{Status: fix.StatusFixed, Installed: []string{"1.0.1"}, Resolved: []model.Finding{ui}},
				Tests:   bundle.Tests{Before: bundle.TestsPassed, After: bundle.TestsPassed},
			}
			tt.change(&item)
			text := body(item, nil)
			for _, want := range tt.want {
				if !strings.Contains(text, want) {
					t.Errorf("missing %q in:\n%s", want, text)
				}
			}
			for _, wrong := range tt.missing {
				if strings.Contains(text, wrong) {
					t.Errorf("%q in:\n%s", wrong, text)
				}
			}
		})
	}
}

// The results come from a job that ran code of strangers.
func FuzzBundle(f *testing.F) {
	const plan = `"plan":{"ecosystem":"npm","name":"ui","targets":[{"path":"package-lock.json","to":"2.0.0"}],"findings":[{"advisory":{"id":"CVE-1"}}]`
	f.Add([]byte(`{"version":1,"repositories":[{"name":"acme/web","fixes":[{` + plan + `},"outcome":{"status":"fixed","resolved":[{"advisory":{"id":"CVE-1"}}]},"agent":{"changed":true}}]}]}`))
	f.Add([]byte(`{"version":1,"repositories":[{"name":"acme/web","fixes":[{` + plan + `,"workaround":true},"checks":{"commit":"` + strings.Repeat("0", 40) + `","failed":[{"name":"types"}]}}]}]}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "result.json"), data, 0o600); err != nil {
			t.Fatal(err)
		}
		results, err := bundle.Read(dir)
		if err != nil {
			return
		}
		for _, repository := range results.Repositories {
			for _, item := range repository.Fixes {
				if name := title(item); utf8.RuneCountInString(name) > github.MaxTitle {
					t.Errorf("the title is too long: %s", name)
				}
				proposal.Branch(item.Plan)
				commitMessage(item)
				body(item, repository.Triage.Answers)
				if item.Checks != nil {
					failingText(item, 1, true)
					repairedText(item)
				}
			}
		}
	})
}
