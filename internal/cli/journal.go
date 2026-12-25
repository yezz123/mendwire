package cli

import (
	"cmp"
	"context"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/yezz123/mendwire/internal/access"
	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/fix"
	"github.com/yezz123/mendwire/internal/journal"
	"github.com/yezz123/mendwire/internal/pipeline"
	"github.com/yezz123/mendwire/internal/triage"
)

// working lists the commands that a journal is for. The others only show
// something, except for those of memory: they hold the address of a database, so
// nothing about them is written down.
var working = []string{"check", "triage", "fix", "run", "publish", "digest", "eval", "eval report", "models test"}

// writeDown begins the journal of a command, if a person has turned the journal
// on. Without one, the command works all the same.
func (a *App) writeDown(command *cobra.Command, args []string) {
	_, name, _ := strings.Cut(command.CommandPath(), " ")
	if !slices.Contains(working, name) {
		return
	}
	if a.Journal != "" && a.Getenv(access.HereVariable) != "" {
		if err := a.onlyForUs(command.Context()); err != nil {
			fmt.Fprintf(a.Stderr, "mendwire: nothing is written into the journal, because %v\n", err)
			return
		}
	}
	project, folder := "", ""
	if slices.Contains([]string{"check", "triage", "fix"}, name) {
		if dir, err := filepath.Abs(cmp.Or(strings.Join(args, ""), ".")); err == nil {
			project = filepath.Base(dir)
			if whole, err := realPath(dir); err == nil {
				folder = fromHome(whole)
			}
		}
	}
	notes, err := journal.Open(a.Journal, journal.Start{Command: name, Version: Version(), Project: project, Folder: folder, NumbersOnly: name == "eval"})
	if err != nil {
		fmt.Fprintf(a.Stderr, "mendwire: nothing is written into the journal: %v\n", err)
	}
	a.notes = notes
}

// onlyForUs makes sure that the repository of a workflow is private. The workflow
// keeps the journal there, for everybody who can read the repository, and a reason
// of an agent can describe private code. When GitHub does not tell, it counts as
// public.
func (a *App) onlyForUs(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	name := a.Getenv(access.HereVariable)
	var problem error
	for _, token := range slices.Compact([]string{a.githubToken(), a.Getenv(access.ReadVariable)}) {
		found, err := a.github(token).Repository(ctx, name)
		switch {
		case err == nil && found.Private:
			return nil
		case err == nil:
			return fmt.Errorf("%s is public, and a journal can describe private code", name)
		}
		problem = cmp.Or(problem, err)
	}
	return fmt.Errorf("GitHub does not say that %s is private. Give this step a GITHUB_TOKEN: %w", name, problem)
}

// checked writes down what a run found out about a repository.
func (a *App) checked(cfg config.Config, found bundle.Repository) {
	entry := journal.Repository{
		Name: found.Name, Commit: found.Commit, Findings: len(found.Scan.Findings), Urgent: pipeline.Urgent(cfg, found),
		Waiting: found.Triage.Waiting, Later: found.Postponed, Seconds: found.Seconds, Error: found.Error,
		Problems:   slices.Concat(found.Scan.Problems, found.Weaknesses.Problems, found.Triage.Problems),
		Weaknesses: len(found.Weaknesses.Found), Looked: found.Weaknesses.Checked,
	}
	for _, item := range found.Fixes {
		if item.Patch != "" {
			entry.Updates++
		}
	}
	a.notes.Weaknesses(found.Name, found.Weaknesses.Found)
	a.notes.Repository(entry)
	a.decided(found.Name, triage.Decisions(found.Scan.Findings, found.Triage.Answers))
	for _, item := range found.Fixes {
		a.notes.Update(updated(found.Name, item))
	}
}

// decided writes down the answers of the agent.
func (a *App) decided(repository string, decisions []triage.Decided) {
	for _, item := range decisions {
		entry := journal.Answer{
			Repository: repository, Vulnerability: item.Vulnerability, Package: item.Package, Ecosystem: item.Ecosystem, Versions: item.Versions,
			Verdict: string(item.Verdict), Reach: string(item.Reach), Priority: item.Priority.String(), Reason: item.Said(),
		}
		for _, proof := range item.Proof {
			entry.Proof = append(entry.Proof, proof.String())
		}
		a.notes.Answer(entry)
	}
}

func updated(repository string, item bundle.Fix) journal.Update {
	entry := journal.Update{
		Repository: repository, Package: item.Plan.Name, Ecosystem: item.Plan.Ecosystem,
		From: strings.Join(item.Plan.From(), ", "), To: strings.Join(item.Plan.Wanted(), ", "),
		Status: string(item.Outcome.Status), TestsBefore: string(item.Tests.Before), TestsAfter: string(item.Tests.After),
		Ready: item.Patch != "", Agent: item.Agent != nil && item.Agent.Attempts > 0,
	}
	if item.Skipped != "" {
		entry.Status = "waiting"
	}
	if item.Patch == "" || item.Outcome.Status != fix.StatusFixed || item.Tests.Broken() {
		entry.Reason = item.Reason()
	}
	if item.Tests.Broken() {
		entry.Reason = "the update breaks the project's tests"
	}
	for _, finding := range item.Plan.Findings {
		entry.Vulnerabilities = append(entry.Vulnerabilities, finding.Advisory.ID)
	}
	slices.Sort(entry.Vulnerabilities)
	entry.Vulnerabilities = slices.Compact(entry.Vulnerabilities)
	return entry
}
