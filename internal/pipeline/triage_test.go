package pipeline

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/gittest"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/scan"
	"github.com/yezz123/mendwire/internal/source"
	"github.com/yezz123/mendwire/internal/triage"
)

// sources reports two packages: a critical one and a medium one.
type sources struct{}

func (sources) Name() string { return "two" }

func (sources) Find(_ context.Context, components []model.Component) (source.Result, error) {
	var result source.Result
	for _, component := range components {
		severity := map[string]model.Severity{"ui": model.SeverityMedium, "zip": model.SeverityCritical}[component.Name]
		if component.Version == "1.0.0" {
			result.Matches = append(result.Matches, source.Match{
				Component: component, Fixed: "2.0.0", Advisory: model.Advisory{ID: "CVE-" + component.Name, Summary: "Bad unzipAll()", Severity: severity},
			})
		}
	}
	return result, nil
}

// reader says that ui is affected and zip is not.
type reader struct {
	mu    sync.Mutex
	asked int
	err   error
	// closed lists the files that the agent could not see.
	closed []string
	// saw holds the questions, and exposure is a part of every answer.
	saw      []triage.Question
	exposure triage.Exposures
}

func (r *reader) Ask(_ context.Context, dir string, question triage.Question, _ float64) (triage.Reply, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.asked++
	r.saw = append(r.saw, question)
	r.closed = closedIn(dir)
	if r.err != nil {
		return triage.Reply{CostUSD: 0.01}, r.err
	}
	reply := triage.Reply{CostUSD: 0.1}
	for _, vulnerability := range question.Vulnerabilities {
		answer := triage.Answer{Vulnerability: vulnerability.ID, Verdict: triage.NotAffected, Reason: "Nothing calls unzipAll here.", Proof: []triage.Proof{{Search: "unzipAll"}}, Exposure: r.exposure}
		if question.Package == "ui" {
			answer.Verdict, answer.Reach, answer.Reason = triage.Affected, triage.ReachEasy, "The page renders ui for everyone."
			answer.Proof = []triage.Proof{{File: "code.txt", Line: 1, Text: "uses ui 1"}}
		}
		reply.Answers = append(reply.Answers, answer)
	}
	return reply, nil
}

// closedIn lists the files that hold a notice instead of their text.
func closedIn(dir string) []string {
	var closed []string
	_ = filepath.WalkDir(dir, func(path string, _ fs.DirEntry, _ error) error {
		if data, err := os.ReadFile(path); err == nil && strings.HasPrefix(string(data), "Mendwire closed this file") {
			name, _ := filepath.Rel(dir, path)
			closed = append(closed, filepath.ToSlash(name))
		}
		return nil
	})
	return closed
}

func runTriage(t *testing.T, asker *reader, memory *Memory, change func(*config.Config)) bundle.Repository {
	t.Helper()
	return runTriageWith(t, asker, memory, change, func(*Pipeline) {})
}

func runTriageWith(t *testing.T, asker *reader, memory *Memory, change func(*config.Config), adjust func(*Pipeline)) bundle.Repository {
	t.Helper()
	fake := &tools{npm: func(string) (string, error) { return "", errors.New("offline") }}
	got, _ := runWith(t, fake, change, func(p *Pipeline) {
		p.Engine = &scan.Engine{Sources: []source.Source{sources{}}}
		p.Triager = &triage.Triager{Asker: asker, Budget: triage.NewBudget(5), Memory: memory, Now: time.Now}
		clone := p.CloneURL
		p.CloneURL = func(name string) string {
			dir := clone(name)
			gittest.Write(t, dir, "package-lock.json", lockBoth("1.0.0"))
			gittest.Commit(t, dir)
			return dir
		}
		adjust(p)
	})
	return got
}

func packages(result bundle.Repository) string {
	var names []string
	for _, item := range result.Fixes {
		names = append(names, item.Plan.Name)
	}
	return strings.Join(names, " ")
}

func TestTriageDecidesTheOrderOnlyWhenItLeads(t *testing.T) {
	t.Parallel()
	for mode, want := range map[config.TriageMode]string{config.TriageWatch: "zip", config.TriageSuggest: "zip", config.TriageLead: "ui zip"} {
		got := runTriage(t, &reader{}, LoadMemory(""), func(cfg *config.Config) { cfg.Triage.Mode, cfg.Agent.Enabled = mode, false })
		if packages(got) != want || len(got.Triage.Answers) != 2 {
			t.Errorf("%s: updates %q, want %q, answers %+v", mode, packages(got), want, got.Triage.Answers)
		}
	}
}

func TestTriageInReportMode(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "memory.json")
	asker := &reader{}
	report := func(cfg *config.Config) { cfg.Mode, cfg.Triage.Mode = config.ModeReport, config.TriageWatch }
	memory := LoadMemory(path)
	got := runTriage(t, asker, memory, report)
	if len(got.Triage.Answers) != 2 || got.Triage.CostUSD != 0.2 || asker.asked != 2 {
		t.Fatalf("triage = %+v after %d questions", got.Triage, asker.asked)
	}
	if err := memory.Save(); err != nil {
		t.Fatal(err)
	}
	if again := runTriage(t, asker, LoadMemory(path), report); len(again.Triage.Answers) != 2 || asker.asked != 2 || again.Triage.CostUSD != 0 {
		t.Errorf("the second run asked again: %d questions, %+v", asker.asked, again.Triage)
	}

	cfg := config.Default()
	report(&cfg)
	var out bytes.Buffer
	if err := Summary(&out, cfg, bundle.Bundle{Repositories: []bundle.Repository{got}}); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"The agent cost $0.20.", "| high | CVE-ui in `ui` | yes | The page renders ui for everyone. |", "| low | CVE-zip in `zip` | no, not confirmed |"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q in:\n%s", want, out.String())
		}
	}
}

// Someone who asks gets an answer, also about a package that only development
// tools use. The agent hears nothing about the other findings.
func TestAPersonAsks(t *testing.T) {
	t.Parallel()
	origin, asker := project(t), &reader{}
	gittest.Write(t, origin, "package-lock.json", `{"packages":{"node_modules/ui":{"version":"1.0.0","dev":true},"node_modules/zip":{"version":"1.0.0"}}}`)
	gittest.Commit(t, origin)
	pipeline := &Pipeline{
		Engine: &scan.Engine{Sources: []source.Source{sources{}}}, Runner: &tools{}, Log: slog.New(slog.DiscardHandler),
		Triager:  &triage.Triager{Asker: asker, Budget: triage.NewBudget(5), Now: time.Now},
		CloneURL: func(string) string { return origin },
	}
	got, err := pipeline.Look(t.Context(), []config.Repository{{Name: "acme/web"}}, "Is ui a problem?",
		func(finding model.Finding) bool { return finding.Component.Name == "ui" })
	if err != nil || len(got) != 1 || got[0].Error != "" || len(got[0].Triage.Answers) != 1 || asker.asked != 1 {
		t.Errorf("%d questions, %+v, %v", asker.asked, got, err)
	}
}

// stopping answers about the first package, and is stopped at the next one.
type stopping struct {
	reader
	answered chan struct{}
	stop     func()
}

func (s *stopping) Ask(ctx context.Context, dir string, question triage.Question, budgetUSD float64) (triage.Reply, error) {
	if question.Package == "ui" {
		defer close(s.answered)
		return s.reader.Ask(ctx, dir, question, budgetUSD)
	}
	<-s.answered
	s.stop()
	return triage.Reply{CostUSD: 0.1}, ctx.Err()
}

// The answers from before the stop are paid for, so the results keep them.
func TestAStoppedRunKeepsItsAnswers(t *testing.T) {
	t.Parallel()
	for name, run := range map[string]func(context.Context, *Pipeline) (bundle.Repository, error){
		"a run": func(ctx context.Context, p *Pipeline) (bundle.Repository, error) {
			result, err := p.Run(ctx, t.TempDir())
			return result.Repositories[0], err
		},
		"a person's question": func(ctx context.Context, p *Pipeline) (bundle.Repository, error) {
			got, err := p.Look(ctx, p.Config.Repositories, "Is it a problem?", func(model.Finding) bool { return true })
			return got[0], err
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx, stop := context.WithCancel(t.Context())
			origin := project(t)
			gittest.Write(t, origin, "package-lock.json", lockBoth("1.0.0"))
			gittest.Commit(t, origin)
			cfg := config.Default()
			cfg.Mode, cfg.Triage.Mode, cfg.Limits.Parallel = config.ModeReport, config.TriageWatch, 1
			cfg.Repositories = []config.Repository{{Name: "acme/web"}}
			got, err := run(ctx, &Pipeline{
				Config: cfg, Engine: &scan.Engine{Sources: []source.Source{sources{}}}, Runner: &tools{}, Log: slog.New(slog.DiscardHandler),
				Triager:  &triage.Triager{Asker: &stopping{answered: make(chan struct{}), stop: stop}, Budget: triage.NewBudget(5), Now: time.Now},
				CloneURL: func(string) string { return origin },
			})
			if !errors.Is(err, context.Canceled) || got.Error != "the run was stopped before this repository was finished" {
				t.Errorf("%q, %v", got.Error, err)
			}
			if len(got.Triage.Answers) != 1 || got.Triage.Answers[0].Package != "ui" || got.Triage.Waiting != 1 {
				t.Errorf("triage = %+v", got.Triage)
			}
		})
	}
}

func TestTriageFailuresDoNotStopTheRun(t *testing.T) {
	t.Parallel()
	got := runTriage(t, &reader{err: errors.New("overloaded")}, LoadMemory(""), func(cfg *config.Config) { cfg.Triage.Mode, cfg.Agent.Enabled = config.TriageLead, false })
	if got.Error != "" || packages(got) != "zip" || got.Triage.Waiting != 2 || len(got.Triage.Problems) != 1 {
		t.Errorf("result = %+v", got)
	}
}

func TestIgnoreEntriesCanNameARepository(t *testing.T) {
	t.Parallel()
	got := runTriage(t, &reader{}, LoadMemory(""), func(cfg *config.Config) {
		cfg.Mode = config.ModeReport
		cfg.Ignore = []config.Ignore{{ID: "CVE-ui", Reason: "x", Repository: "acme/web"}, {ID: "CVE-zip", Reason: "x", Repository: "acme/api"}}
	})
	if len(got.Scan.Ignored) != 1 || got.Scan.Ignored[0].Advisory.ID != "CVE-ui" || len(got.Scan.Findings) != 1 {
		t.Errorf("scan = %+v", got.Scan)
	}
}
