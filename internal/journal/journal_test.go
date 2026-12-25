package journal

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/yezz123/mendwire/internal/llm"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/steer"
)

const key = "ghp_abcdefghijklmnopqrstuvwxyz0123456789"

func open(t *testing.T, folder string) *Journal {
	t.Helper()
	j, err := Open(folder, Start{Command: "run", Version: "1.0"})
	if err != nil {
		t.Fatal(err)
	}
	return j
}

func only(t *testing.T, folder string, now time.Time) Run {
	t.Helper()
	runs, err := (&Reader{Folder: folder}).Runs(now)
	if err != nil || len(runs) != 1 {
		t.Fatalf("%d runs, %v", len(runs), err)
	}
	return runs[0]
}

func TestJournalTellsWhatHappened(t *testing.T) {
	t.Parallel()
	folder := filepath.Join(t.TempDir(), "journal")
	j := open(t, folder)
	work := j.Begin(Job{Kind: "triage", Repository: "acme/web", Subject: "next", Model: "m", Runs: "team"})
	other := j.Begin(Job{Kind: "repair", Subject: "lodash", Model: "m", Runs: "agent"})
	work.Turn(Turn{Agent: "lead", Usage: llm.Usage{Input: 100, Cached: 50, Output: 10}, CostUSD: 0.25})
	work.Turn(Turn{Agent: "investigate-1", Usage: llm.Usage{Input: 1000, Output: 20}, CostUSD: 0.5})
	work.Tool(Tool{Agent: "investigate-1", Name: "read_file", Target: "a.py", Characters: 40})
	work.Tool(Tool{Agent: "lead", Name: "graph_outline", Target: "a.py", Characters: 40})
	work.Tool(Tool{Agent: "lead", Name: "graph_path", Characters: 70})
	work.Tool(Tool{Agent: "lead", Name: "graph_path", Failed: true})
	work.End(0.75, false, nil)
	other.Turn(Turn{Agent: "lead", Turns: 7, CostUSD: 0.25})
	other.End(2, false, errors.New("it ran out of time")) // nobody knows what the last request cost
	free := j.Begin(Job{Kind: "repair", Subject: "left-pad", Model: "no-price", Runs: "agent"})
	free.Turn(Turn{Agent: "agent"})
	free.End(0, true, nil)
	j.Weaknesses("acme/web", slices.Repeat([]model.Weakness{{Tool: "zizmor", Rule: "artipacked", Severity: model.SeverityLow}}, maxWeaknesses+5))
	j.Repository(Repository{Name: "acme/web", Findings: 3})
	j.Answer(Answer{Vulnerability: "CVE-1", Verdict: "affected", Proof: []string{"a.py:1"}})
	j.Update(Update{Repository: "acme/web", Package: "next", Status: "fixed"})
	j.Pull(Pull{Repository: "acme/web", Package: "next", Status: "created"})
	slog.New(j.Handler()).With("repository", "acme/web").WithGroup("g").Warn("careful", "error", errors.New("x"), "empty", "")
	slog.New(j.Handler()).Debug("nobody wants to know")
	if err := j.Close(1, nil); err != nil {
		t.Fatal(err)
	}

	run := only(t, folder, time.Now())
	if run.State != Finished || run.Start.Command != "run" || run.Ended.IsZero() || run.ID == "" {
		t.Errorf("%+v", run)
	}
	if want := (Total{Turns: 10, Usage: llm.Usage{Input: 1100, Cached: 50, Output: 30}, CostUSD: 2.75, Unknown: true}); run.Total != want {
		t.Errorf("total %+v, want %+v", run.Total, want)
	}
	first, second := run.Works[0], run.Works[1]
	if third := run.Works[2]; first.Total.Unknown || !third.Total.Unknown || !third.Agents[0].Total.Unknown {
		t.Errorf("only the last model has no price: %+v", run.Works)
	}
	if first.State != Finished || len(first.Agents) != 2 || first.Agents[0].Name != "lead" || first.Agents[1].Total.Usage.Input != 1000 || first.Agents[1].Last != "read_file a.py" {
		t.Errorf("%+v", first)
	}
	if want := (Maps{Answers: 2, Failed: 1, Characters: 110}); first.Maps != want {
		t.Errorf("maps %+v, want %+v", first.Maps, want)
	}
	if second.State != Failed || second.Error != "it ran out of time" || second.Total.CostUSD != 2 || second.Total.Turns != 7 {
		t.Errorf("%+v", second)
	}
	if len(run.Repositories) != 1 || len(run.Answers) != 1 || len(run.Updates) != 1 || len(run.Pulls) != 1 || len(run.Logs) != 1 {
		t.Errorf("%+v", run)
	}
	if len(run.Weaknesses) != maxWeaknesses || run.Weaknesses[0].Repository != "acme/web" || run.Weaknesses[0].ID() != "zizmor/artipacked" || run.Weaknesses[0].Severity != model.SeverityLow {
		t.Errorf("%d problems in its files", len(run.Weaknesses))
	}
	if want := []Value{{"repository", "acme/web"}, {"g.error", "x"}}; !slices.Equal(run.Logs[0].Values, want) || run.Logs[0].Level != "warn" {
		t.Errorf("%+v", run.Logs[0])
	}
}

func TestAJobThatAPersonStopped(t *testing.T) {
	t.Parallel()
	folder := t.TempDir()
	j := open(t, folder)
	j.Begin(Job{Subject: "next"}).End(0.1, false, fmt.Errorf("the lead: %w", steer.ErrStopped))
	j.Begin(Job{Subject: "react"}).End(0.1, false, errors.New("the model is overloaded"))
	_ = j.Close(0, nil)
	if works := only(t, folder, time.Now()).Works; len(works) != 2 || works[0].State != Stopped || works[0].Error == "" || works[1].State != Failed {
		t.Errorf("%+v", works)
	}
}

func TestJournalKeepsNoKeys(t *testing.T) {
	t.Parallel()
	folder := t.TempDir()
	j := open(t, folder)
	work := j.Begin(Job{Subject: key})
	work.Turn(Turn{Error: "wrong key " + key})
	work.Tool(Tool{Target: strings.Repeat("x", maxName-10) + "/" + key}) // half a key would not look like one
	work.End(0, false, errors.New(key))
	j.Repository(Repository{Folder: key, Looked: []string{key}, Problems: []string{key}})
	j.Weaknesses(key, []model.Weakness{{Tool: key, Rule: key, Title: key, File: "a/" + key, URL: key, Commit: key}})
	j.Answer(Answer{Reason: key})
	j.Update(Update{Reason: key})
	j.Pull(Pull{Reason: key})
	slog.New(j.Handler()).Error(key, "error", key)
	_ = j.Close(2, errors.New("refused: "+key+"\n\x1b[31mred"))
	names, _ := files(folder)
	written, err := os.ReadFile(filepath.Join(folder, names[0]))
	if err != nil || strings.Contains(string(written), key[:8]) {
		t.Errorf("%v\n%s", err, written)
	}
	if run := only(t, folder, time.Now()); run.State != Failed || run.Error != "refused: [removed] [31mred" {
		t.Errorf("%q", run.Error)
	}
	info, err := os.Stat(filepath.Join(folder, names[0]))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("%v, %v", info.Mode(), err)
	}
}

// An eval asks questions that stay hidden from people who read the journal.
func TestJournalOfNumbersDoesNotSayWhatTheWorkIsAbout(t *testing.T) {
	t.Parallel()
	folder := t.TempDir()
	j, err := Open(folder, Start{Command: "eval", NumbersOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	const secret = "left-pad"
	work := j.Begin(Job{Kind: "triage", Repository: "acme/web", Subject: secret, Model: "m", Runs: "agent", BudgetUSD: 2})
	work.Turn(Turn{Agent: "lead", Usage: llm.Usage{Input: 100, Output: 10}, CostUSD: 0.25})
	work.Tool(Tool{Agent: "lead", Name: "read_file", Target: secret + ".js", Characters: 40})
	work.Turn(Turn{Agent: "lead", Error: "refused: " + secret})
	work.End(0.25, false, errors.New("refused: "+secret))
	j.Begin(Job{Kind: "triage", Subject: secret}).End(0, false, nil)
	j.Repository(Repository{Name: "acme/web", Problems: []string{secret}})
	j.Weaknesses("acme/web", []model.Weakness{{File: secret}})
	j.Answer(Answer{Package: secret})
	j.Update(Update{Package: secret})
	j.Pull(Pull{Package: secret})
	slog.New(j.Handler()).Warn("no answer", "repository", "acme/web", "model", "m", "arm", "single", "question", secret, "error", secret, "problems", []string{secret})
	if err := j.Close(2, errors.New("question "+secret+" is broken")); err != nil {
		t.Fatal(err)
	}

	names, _ := files(folder)
	written, err := os.ReadFile(filepath.Join(folder, names[0]))
	if err != nil || strings.Contains(string(written), secret) {
		t.Errorf("%v\n%s", err, written)
	}
	run := only(t, folder, time.Now())
	if run.State != Failed || run.Error != noReason || len(run.Works) != 2 || len(run.Repositories)+len(run.Weaknesses)+len(run.Answers)+len(run.Updates)+len(run.Pulls) != 0 {
		t.Fatalf("%+v", run)
	}
	if want := (Total{Turns: 2, Usage: llm.Usage{Input: 100, Output: 10}, CostUSD: 0.25}); run.Total != want {
		t.Errorf("total %+v, want %+v", run.Total, want)
	}
	first := run.Works[0]
	if first.State != Failed || first.Error != noReason || first.Repository != "acme/web" || first.Model != "m" || first.BudgetUSD != 2 || first.Agents[0].Last != "read_file" {
		t.Errorf("%+v", first)
	}
	if second := run.Works[1]; second.State != Finished || second.Error != "" {
		t.Errorf("%+v", second)
	}
	if want := []Value{{"repository", "acme/web"}, {"model", "m"}, {"arm", "single"}}; !slices.Equal(run.Logs[0].Values, want) || run.Logs[0].Message != "no answer" {
		t.Errorf("%+v", run.Logs[0])
	}
}

func TestJournalThatIsOffDoesNothing(t *testing.T) {
	t.Parallel()
	j, err := Open("", Start{})
	if j != nil || err != nil {
		t.Fatal(j, err)
	}
	work := j.Begin(Job{})
	work.Turn(Turn{})
	work.Tool(Tool{})
	work.End(1, false, nil)
	j.Answer(Answer{})
	slog.New(j.Handler()).Error("x")
	if err := j.Close(0, nil); err != nil {
		t.Error(err)
	}
	if Folder("off") != "" {
		t.Error("off is not off")
	}
	if got, want := Folder("/a/b"), "/a/b"; got != want {
		t.Errorf("%q, want %q", got, want)
	}
}

func TestSilentCommandWasStopped(t *testing.T) {
	t.Parallel()
	folder := t.TempDir()
	j := open(t, folder)
	j.Begin(Job{Kind: "triage"})
	reader := &Reader{Folder: folder}
	for later, want := range map[time.Duration]State{0: Running, silence / 2: Running, 2 * silence: Stopped} {
		runs, err := reader.Runs(time.Now().Add(later))
		if err != nil || runs[0].State != want || runs[0].Works[0].State != want || runs[0].Ended.IsZero() != (want == Running) {
			t.Errorf("after %s: %+v, %v", later, runs, err)
		}
	}
	_ = j.Close(0, nil)
	if runs, _ := reader.Runs(time.Now().Add(2 * silence)); runs[0].State != Finished { // it reads the file again
		t.Errorf("%+v", runs)
	}
}

func TestReaderSkipsWhatIsNoJournal(t *testing.T) {
	t.Parallel()
	folder := t.TempDir()
	const good = "20260102T030405Z-abcdefgh.jsonl"
	for name, text := range map[string]string{
		"notes.jsonl":                     `{"time":"2026-01-02T03:04:05Z","start":{"command":"run"}}`,
		"20260102T030405Z-empty000.jsonl": "",
		"20260102T030405Z-other000.jsonl": "hello\n{}\n",
		good:                              `{"time":"2026-01-02T03:04:05Z","start":{"command":"run"}}` + "\nnull\n{\"turn\":{\"work\":9}}\n{\"tool\":{}}\n{\"done\":{\"work\":-1}}\n{\"log\":{\"mess",
	} {
		if err := os.WriteFile(filepath.Join(folder, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(filepath.Join(folder, good), filepath.Join(folder, "20260102T030405Z-linklink.jsonl")); err != nil {
		t.Fatal(err)
	}
	if run := only(t, folder, time.Now().Add(2*silence)); run.ID+suffix != good || run.State != Stopped {
		t.Errorf("%+v", run)
	}
}

func TestOldJournalsAreDeleted(t *testing.T) {
	t.Parallel()
	folder := t.TempDir()
	old := "20250102T030405Z-abcdefgh.jsonl"
	for _, name := range []string{old, "keep.jsonl"} {
		if err := os.WriteFile(filepath.Join(folder, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	_ = open(t, folder).Close(0, nil)
	if _, err := os.Stat(filepath.Join(folder, old)); !os.IsNotExist(err) {
		t.Error("the old one is still there")
	}
	if err := Forget(folder); err == nil { // the folder holds something else
		t.Error("the folder cannot be gone")
	}
	names, err := files(folder)
	if err != nil || len(names) != 0 {
		t.Errorf("%q, %v", names, err)
	}
	if err := os.Remove(filepath.Join(folder, "keep.jsonl")); err != nil {
		t.Fatal(err)
	}
	for range 2 { // also when there is nothing to forget
		if err := Forget(folder); err != nil {
			t.Error(err)
		}
	}
}

func FuzzRead(f *testing.F) {
	f.Add(`{"time":"2026-01-02T03:04:05Z","start":{"command":"run"}}` + "\n" + `{"job":{"work":1}}` + "\n" + `{"turn":{"work":1,"agent":"lead"}}` + "\n" + `{"done":{"work":1,"cost_usd":1}}`)
	f.Add(`{"tool":{"work":1,"name":"graph_x","characters":-1}}` + "\n" + `{"end":{"exit":1}}`)
	f.Fuzz(func(t *testing.T, text string) {
		run, err := read(strings.NewReader(text))
		if err == nil && run.Started.IsZero() {
			t.Error("a run needs a start")
		}
	})
}
