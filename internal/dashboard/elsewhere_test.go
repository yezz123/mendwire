package dashboard

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/yezz123/mendwire/internal/github"
	"github.com/yezz123/mendwire/internal/journal"
	"github.com/yezz123/mendwire/internal/llm"
	"github.com/yezz123/mendwire/internal/model"
)

const journalName = "20260102T030405Z-abcdefgh.jsonl"

// journalOf returns what a run writes into its journal.
func journalOf(t *testing.T, write func(*journal.Journal)) string {
	t.Helper()
	folder := t.TempDir()
	notes, err := journal.Open(folder, journal.Start{Command: "run"})
	if err != nil {
		t.Fatal(err)
	}
	write(notes)
	if err := notes.Close(0, nil); err != nil {
		t.Fatal(err)
	}
	files, err := filepath.Glob(filepath.Join(folder, "*"))
	if err != nil || len(files) != 1 {
		t.Fatalf("%q, %v", files, err)
	}
	text, err := os.ReadFile(files[0])
	if err != nil {
		t.Fatal(err)
	}
	return string(text)
}

func archive(t testing.TB, files map[string]string) []byte {
	t.Helper()
	var packed bytes.Buffer
	writer := zip.NewWriter(&packed)
	for name, text := range files {
		header := &zip.FileHeader{Name: name, Method: zip.Deflate}
		if strings.HasPrefix(name, "link/") {
			header.SetMode(fs.ModeSymlink | 0o777)
		}
		file, err := writer.CreateHeader(header)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := file.Write([]byte(text)); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return packed.Bytes()
}

// keep puts an artifact of a workflow run into the central repository.
func (s *site) keep(id int64, data []byte, change func(*github.Artifact)) {
	artifact := github.Artifact{ID: id, Name: "mendwire-journal", Size: int64(len(data)), CreatedAt: time.Now()}
	artifact.Run.ID, artifact.Run.Repository, artifact.Run.HeadRepository = 100+id, 1, 1
	if change != nil {
		change(&artifact)
	}
	s.hub.Artifacts = append(s.hub.Artifacts, artifact)
	if data != nil {
		s.hub.Archives[id] = data
	}
}

func (s *site) fetch(last loaded) loaded { return s.source.fetch(s.t.Context(), last, time.Now()) }

func TestRunsInWorkflows(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	s.keep(1, archive(t, map[string]string{journalName: journalOf(t, func(notes *journal.Journal) {
		work := notes.Begin(journal.Job{Kind: "triage", Model: "test/m", Subject: "left-pad"})
		work.Turn(journal.Turn{Agent: "agent", Usage: llm.Usage{Input: 100}, CostUSD: 0.5})
		work.End(0.5, false, nil)
	})}), nil)
	s.get(s.first)

	// The first answer does not wait for GitHub.
	var activity Activity
	for until := time.Now().Add(10 * time.Second); len(activity.Runs) == 0 && time.Now().Before(until); time.Sleep(10 * time.Millisecond) {
		activity = load[Activity](s, "/api/activity")
	}
	if len(activity.Runs) != 1 || len(activity.Missing) != 0 {
		t.Fatalf("%+v", activity)
	}
	run := activity.Runs[0]
	want := journal.Place{Repository: "acme/security", URL: "https://github.com/acme/security/actions/runs/101"}
	if run.ID != "github-1-1" || run.Start.Command != "run" || run.State != journal.Finished || *run.Place != want {
		t.Errorf("%+v at %+v", run, run.Place)
	}
	if len(activity.Usage) != 1 || !activity.Usage[0].GitHub || activity.Usage[0].Total.CostUSD != 0.5 {
		t.Errorf("usage %+v", activity.Usage)
	}
	if one := load[journal.Run](s, "/api/runs/github-1-1"); one.Place == nil || *one.Place != want {
		t.Errorf("%+v", one)
	}
}

func TestJournalsAreLoadedOnce(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	good := archive(t, map[string]string{journalName: journalOf(t, func(*journal.Journal) {})})
	s.keep(1, good, nil)
	s.keep(2, nil, nil) // GitHub does not have it yet
	s.keep(3, []byte("this is no archive"), nil)
	downloads := 0
	s.hub.Refuse = func(r *http.Request) bool {
		if strings.HasSuffix(r.URL.Path, "/zip") {
			downloads++
		}
		return false
	}
	first := s.fetch(loaded{})
	if len(first.runs) != 1 || downloads != 3 || len(first.missing) != 2 || !strings.Contains(first.missing[1], "1 journal more") {
		t.Fatalf("%d runs, %d downloads, missing %q", len(first.runs), downloads, first.missing)
	}
	s.hub.Archives[2] = good
	second := s.fetch(first)
	if len(second.runs) != 2 || downloads != 4 || len(second.missing) != 1 || !strings.Contains(second.missing[0], "/runs/103 cannot be read") {
		t.Errorf("%d runs, %d downloads, missing %q", len(second.runs), downloads, second.missing)
	}
	// When GitHub is gone, what was there stays, and the page says so.
	s.hub.Refuse = func(*http.Request) bool { return true }
	if third := s.fetch(second); len(third.runs) != 2 || len(third.missing) != 1 || !strings.Contains(third.missing[0], "acme/security are missing") {
		t.Errorf("%d runs, missing %q", len(third.runs), third.missing)
	}
}

func TestJournalsThatDoNotCount(t *testing.T) {
	t.Parallel()
	good := archive(t, map[string]string{journalName: journalOf(t, func(*journal.Journal) {})})
	for name, change := range map[string]func(*site, *github.Artifact){
		"public repository": func(s *site, _ *github.Artifact) { s.hub.Private = false },
		"another artifact":  func(_ *site, a *github.Artifact) { a.Name = "mendwire-results" },
		"expired":           func(_ *site, a *github.Artifact) { a.Expired = true },
		"too old":           func(_ *site, a *github.Artifact) { a.CreatedAt = time.Now().Add(-oldest - time.Hour) },
		"from a fork":       func(_ *site, a *github.Artifact) { a.Run.HeadRepository = 2 },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := newSite(t)
			s.keep(1, good, func(a *github.Artifact) { change(s, a) })
			if got := s.fetch(loaded{}); len(got.runs) != 0 || len(got.missing) != 0 {
				t.Errorf("%d runs, missing %q", len(got.runs), got.missing)
			}
		})
	}
}

func TestOnlyTheNewestJournals(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	good := archive(t, map[string]string{journalName: journalOf(t, func(*journal.Journal) {})})
	for i := range int64(maxKept + 5) {
		name := artifacts[i%2]
		s.keep(i+1, good, func(a *github.Artifact) { a.Name, a.CreatedAt = name, time.Now().Add(time.Duration(i)*time.Second) })
	}
	got := s.fetch(loaded{})
	if len(got.runs) != maxKept || got.runs[0].ID != fmt.Sprintf("github-%d-1", maxKept+5) || len(got.missing) != 1 || !strings.Contains(got.missing[0], "Only the newest") {
		t.Errorf("%d runs, missing %q", len(got.runs), got.missing)
	}
}

// The code of a project can write what it wants into the journal of its workflow.
func TestBrokenAndInventedJournals(t *testing.T) {
	t.Parallel()
	start := `{"time":"` + time.Now().UTC().Format(time.RFC3339) + `","start":{"command":"run"}}` + "\n"
	many := map[string]string{}
	for i := range maxFiles + 3 {
		many[fmt.Sprintf("20260102T030405Z-abcdefg%c.jsonl", 'a'+i)] = start
	}
	for name, tt := range map[string]struct {
		data   []byte
		change func(*github.Artifact)
		runs   int
		cut    bool
		broken bool
	}{
		"no archive":          {data: []byte("PK nothing"), broken: true},
		"empty archive":       {data: archive(t, nil), broken: true},
		"no journal in it":    {data: archive(t, map[string]string{"../../etc/passwd": start, "notes.txt": start}), broken: true},
		"a link":              {data: archive(t, map[string]string{"link/" + journalName: start}), broken: true},
		"no start":            {data: archive(t, map[string]string{journalName: "{}\nnull\n"}), broken: true},
		"too large":           {data: archive(t, map[string]string{journalName: start}), change: func(a *github.Artifact) { a.Size = maxArchive + 1 }, broken: true},
		"too many":            {data: archive(t, many), runs: maxFiles, broken: true},
		"one endless line":    {data: archive(t, map[string]string{journalName: start + strings.Repeat("a", 3*maxJournal)}), runs: 1, cut: true},
		"far more than fits":  {data: archive(t, map[string]string{journalName: strings.Repeat(start, 2*maxJournal/len(start))}), runs: 1, cut: true},
		"a path in its name":  {data: archive(t, map[string]string{"../../" + journalName: start}), runs: 1},
		"written in the past": {data: archive(t, map[string]string{journalName: start}), change: func(a *github.Artifact) { a.CreatedAt = time.Now().Add(-30 * 24 * time.Hour) }, broken: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := newSite(t)
			s.keep(1, tt.data, tt.change)
			got := s.fetch(loaded{})
			if len(got.runs) != tt.runs || (len(got.missing) == 1) != tt.broken {
				t.Fatalf("%d runs, missing %q", len(got.runs), got.missing)
			}
			if tt.runs > 0 && got.runs[0].Cut != tt.cut {
				t.Errorf("cut %t", got.runs[0].Cut)
			}
			if one := got.known[1]; one.size < 0 || one.size > maxJournal {
				t.Errorf("it read %d bytes", one.size)
			}
		})
	}
}

// What a workflow says stands beside what this computer knows, and never in its
// place.
func TestAWorkflowCannotHideWhatHappenedHere(t *testing.T) {
	t.Parallel()
	now := time.Now()
	weak := journal.Weakness{Repository: "acme/web", Tool: "gitleaks", Rule: "key", File: "a.go", Line: 1, Severity: model.SeverityCritical}
	checked := []journal.Repository{{Name: "acme/web", Looked: []string{"gitleaks"}}}
	here := journal.Run{
		ID: "here", Start: journal.Start{Command: "run"}, State: journal.Failed, Error: "it broke", Started: now.Add(-time.Hour),
		Repositories: checked, Weaknesses: []journal.Weakness{weak}, Logs: []journal.LogLine{{Time: now.Add(-time.Hour), Message: "from here"}},
	}
	runs := []journal.Run{}
	place := &journal.Place{Repository: "acme/security", URL: "https://github.com/acme/security/actions/runs/1"}
	for i := range maxRuns + 10 {
		// Newer, and it says that all is well.
		there := journal.Run{ID: fmt.Sprintf("github-%d-1", i), Start: here.Start, State: journal.Finished, Started: now, Repositories: checked, Place: place}
		for range maxLogs/maxRuns + 1 {
			there.Logs = append(there.Logs, journal.LogLine{Time: now, Message: "from there"})
		}
		runs = append(runs, there)
	}
	for i := range maxWeaknesses + 10 {
		other := weak
		other.Line = 100 + i
		runs[0].Weaknesses = append(runs[0].Weaknesses, other)
	}
	runs = byTime(append(runs, here))

	summary := Summarize("test", runs, time.UTC)
	if len(summary.Runs) != maxRuns+1 || summary.Runs[maxRuns].ID != "here" {
		t.Errorf("%d runs", len(summary.Runs))
	}
	if len(summary.Weaknesses) != maxWeaknesses+1 || summary.Weaknesses[0].Run != "here" || summary.Weaknesses[0].Place != nil || summary.Weaknesses[1].Place != place {
		t.Errorf("%d problems, the first is %+v", len(summary.Weaknesses), summary.Weaknesses[0])
	}
	lines := Lines(runs)
	if len(lines) != maxLogs+1 || lines[maxLogs].Message != "from here" || lines[0].Place != place {
		t.Errorf("%d messages", len(lines))
	}
	if blockers := Blockers(runs, nil, Hub{}, now); len(blockers) != 2 || blockers[0].Kind != FromRun && blockers[1].Kind != FromRun {
		t.Errorf("blockers %+v", blockers)
	}
	if blockers := Blockers(runs[:1], nil, Hub{}, now); len(blockers) != 0 {
		t.Errorf("a workflow asks a person for something: %+v", blockers)
	}
}

func FuzzUnpack(f *testing.F) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	start := `{"time":"2026-01-02T03:04:05Z","start":{"command":"run"}}` + "\n"
	f.Add(archive(f, map[string]string{journalName: start + `{"job":{"work":1}}`}))
	f.Add(archive(f, map[string]string{journalName: start, "link/" + journalName: "a"}))
	f.Add([]byte("PK"))
	f.Fuzz(func(t *testing.T, data []byte) {
		got := unpack(data, now, "github-1", journal.Place{Repository: "acme/security"})
		if len(got.runs) > maxFiles || got.size > maxJournal || len(got.runs) == 0 && got.problem == nil {
			t.Errorf("%d runs, %d bytes, %v", len(got.runs), got.size, got.problem)
		}
		for _, run := range got.runs {
			if run.Place == nil || !strings.HasPrefix(run.ID, "github-1-") {
				t.Errorf("%s at %v", run.ID, run.Place)
			}
		}
		if _, err := json.Marshal(Summarize("test", got.runs, time.UTC)); err != nil {
			t.Error(err)
		}
	})
}
