package tui

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/yezz123/mendwire/internal/access"
	"github.com/yezz123/mendwire/internal/dashboard"
	"github.com/yezz123/mendwire/internal/journal"
	"github.com/yezz123/mendwire/internal/steer"
)

var special = map[string]rune{
	"enter": tea.KeyEnter, "esc": tea.KeyEscape, "tab": tea.KeyTab, "up": tea.KeyUp, "down": tea.KeyDown, "end": tea.KeyEnd, "home": tea.KeyHome, "backspace": tea.KeyBackspace, "pgdown": tea.KeyPgDown,
}

// press sends keys, and hands on what follows from them. A tick is left out, or
// this would never end.
func press(m *model, names ...string) (left bool) {
	for _, name := range names {
		key := tea.KeyPressMsg{Text: name}
		if code, ok := special[name]; ok {
			key = tea.KeyPressMsg{Code: code}
		} else if name == "ctrl+c" {
			key = tea.KeyPressMsg{Code: 'c', Mod: tea.ModCtrl}
		}
		_, command := m.Update(key)
		left = follow(m, command) || left
	}
	return left
}

func follow(m *model, command tea.Cmd) (left bool) {
	if command == nil {
		return false
	}
	switch message := command().(type) {
	case tea.BatchMsg:
		for _, command := range message {
			left = follow(m, command) || left
		}
		return left
	case tea.QuitMsg:
		return true
	case nil, tick:
		return false
	default:
		_, command := m.Update(message)
		return follow(m, command)
	}
}

func shown(m *model) string {
	var text strings.Builder
	for _, line := range m.screen() {
		for _, part := range line {
			text.WriteString(part.text)
		}
		text.WriteByte('\n')
	}
	return text.String()
}

func contains(t *testing.T, m *model, wanted ...string) {
	t.Helper()
	text := shown(m)
	for _, part := range wanted {
		if !strings.Contains(text, part) {
			t.Errorf("the screen does not show %q:\n%s", part, text)
		}
	}
}

func lacks(t *testing.T, m *model, unwanted ...string) {
	t.Helper()
	text := shown(m)
	for _, part := range unwanted {
		if strings.Contains(text, part) {
			t.Errorf("the screen shows %q:\n%s", part, text)
		}
	}
}

// hostile is what a stranger could write into the name of a package.
const hostile = "\x1b[31m\x1b]0;title\x07a\u202e\u200b日本語\t\nnext\r👩‍👩‍👧 é"

// strange puts the hostile text into the names of the invented data.
func strange[T any](t *testing.T, value T) T {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	quoted, _ := json.Marshal(hostile)
	inside := bytes.Trim(quoted, `"`)
	for _, name := range []string{"tiny-router", "acme/shop", "acme/legacy", "example-large", "investigate", "opened a pull request", "Its checks", "acme-dev"} {
		data = bytes.ReplaceAll(data, []byte(name), inside)
	}
	var changed T
	if err := json.Unmarshal(data, &changed); err != nil {
		t.Fatal(err)
	}
	return changed
}

func TestEveryPageFillsTheScreen(t *testing.T) {
	t.Parallel()
	// Each width and height at which the screen looks different, and those beside.
	sizes := [][2]int{
		{1, 1}, {20, 50}, {39, 30}, {40, 11}, {40, 12}, {41, 13}, {59, 24}, {60, 17}, {61, 18}, {80, 24}, {99, 27}, {100, 28}, {107, 12}, {126, 30}, {133, 40}, {220, 60},
	}
	states := map[string]func(*model){
		"list":    func(*model) {},
		"open":    func(m *model) { press(m, "end", "enter") },
		"search":  func(m *model) { press(m, "/", "a", "c") },
		"nothing": func(m *model) { press(m, "/", "q", "q", "q", "enter") },
		"help":    func(m *model) { press(m, "?", "down") },
		"dialog":  func(m *model) { m.begin(m.Commands[1]) },
		"empty": func(m *model) {
			m.hasRead(hasRead{})
			m.items, m.hub, m.blockers = nil, dashboard.Hub{}, nil
		},
		"first": func(m *model) {
			m.hasRead(hasRead{err: errors.New(hostile)})
			m.asked, m.asking, m.Journal.On = time.Time{}, true, false
		},
		"output": func(m *model) {
			m.job = &job{command: m.Commands[0], output: &output{}, started: noon, stop: func() {}}
			fmt.Fprintf(m.job.output, "%s\n%s", hostile, strings.Repeat("long ", 100))
			m.views[commandsPage].open = true
			m.site = &Page{}
		},
	}
	for name, change := range states {
		for _, odd := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/%v", name, odd), func(t *testing.T) {
				t.Parallel()
				m := sample(t, 100, 30)
				if odd {
					m.Place = hostile
					m.hasRead(hasRead{runs: strange(t, sampleRuns())})
					m.Update(hasAsked{strange(t, sampleItems()), strange(t, sampleHub())})
				}
				for page := range pages {
					m.width, m.height = 100, 30
					m.dialog, m.help, m.typing = nil, nil, false
					m.views[page] = view{}
					m.show(page)
					change(m)
					for _, size := range sizes {
						fills(t, m, size[0], size[1])
					}
				}
			})
		}
	}
}

var style = regexp.MustCompile(`\x1b\[[0-9;:]*m`)

// fills checks that every line has the right width, also in what is painted.
func fills(t *testing.T, m *model, width, height int) {
	t.Helper()
	m.width, m.height = width, height
	lines, name := m.screen(), pages[m.page].name
	if len(lines) != height {
		t.Fatalf("%s at %d×%d has %d lines", name, width, height, len(lines))
	}
	for i, line := range lines {
		if line.width() != width {
			t.Fatalf("%s at %d×%d: line %d is %d wide: %q", name, width, height, i, line.width(), line)
		}
	}
	for i, text := range strings.Split(style.ReplaceAllString(m.theme.paint(lines), ""), "\n") {
		if at := strings.IndexFunc(text, func(r rune) bool { return unicode.IsControl(r) || r == '\u202e' }); at >= 0 {
			t.Fatalf("%s: line %d has a control character: %q", name, i, text[at:])
		}
		if ansi.StringWidth(text) != width {
			t.Fatalf("%s at %d×%d: line %d is painted %d wide: %q", name, width, height, i, ansi.StringWidth(text), text)
		}
	}
}

func TestPages(t *testing.T) {
	t.Parallel()
	m := sample(t, 140, 40)
	for key, wanted := range map[string][]string{
		"1": {"Waiting for you", "2 stop work", "1 with failed checks", "$18.25", "Agents at work", "investigate", "14 days: $35.61"},
		"2": {"The repositories in mendwire.yml", "mendwire run", "It needs tracker.repository"},
		"3": {"Stops work", "acme-dev cannot write to it", "Can wait", "2 questions without an answer", "2 serious problems in the project's own files"},
		"4": {"tiny-router 2.1.0", "Critical", "Not affected", "GHSA-0000-aaaa-1111", "src/server.ts:41", "#19", "Problems in your own files", "config/settings.py:12", "gitleaks/private-key"},
		"5": {"Update tiny-router to 2.1.4", "acme/web#233", "Workflow runs", "old-parser 0.3.0 → 1.0.0"},
		"6": {"check acme-web", "3 repositories", "$1.92", "3 problems"},
		"7": {"Triage: tiny-router", "a team of agents", "3 min 24 s"},
		"8": {"$35.61", "example-small", "Repair", "Nov 18"},
		"9": {"the map could not be drawn", "Error", "repository=acme/legacy"},
		"0": {"EXAMPLE_API_KEY", "Repositories of mendwire.yml", "Optional"},
	} {
		press(m, key)
		contains(t, m, wanted...)
	}
	press(m, "7") // the limits are the business of the commands
	lacks(t, m, "$1.50", "$2.00", "Budget")

	press(m, "8", "t")
	contains(t, m, "Tokens by day")
	press(m, "p")
	contains(t, m, "in the last 30 days")
	press(m, "9", "w")
	contains(t, m, "1 of 3")
}

func TestLists(t *testing.T) {
	t.Parallel()
	m := sample(t, 120, 40)
	press(m, "6", "down", "down")
	contains(t, m, "3 of 43", "the repository has no lockfile")
	if m.view().id != "r3" {
		t.Errorf("chosen: %q", m.view().id)
	}
	// A new run moves the others, and the chosen one stays the same.
	runs := append([]journal.Run{{ID: "new", Start: journal.Start{Command: "check"}, State: journal.Running, Started: noon}}, sampleRuns()...)
	m.hasRead(hasRead{runs: runs})
	contains(t, m, "4 of 44")
	press(m, "enter")
	contains(t, m, "the update breaks the project's tests", "esc back")
	lacks(t, m, "o GitHub") // there is no page for a run
	press(m, "esc", "end")
	contains(t, m, "44 of 44")
	press(m, "home")
	m.hasRead(hasRead{runs: sampleRuns()})
	contains(t, m, "1 of 43")

	press(m, "/", "P", "u", "b", "x", "backspace", "enter")
	contains(t, m, "1 of 1", "/ Pub", "2 pull requests")
	press(m, "esc")
	contains(t, m, "1 of 43")
	press(m, "/", "q", "q", "q")
	contains(t, m, "Nothing matches")
	press(m, "esc", "tab")
	contains(t, m, "Agents", "1 of 9")

	var opened string
	m.Open = func(_ context.Context, address string) { opened = address }
	if press(m, "5", "o"); opened != "https://github.com/yezz123/mendwire" {
		t.Errorf("opened %q", opened)
	}
	opened = ""
	m.hub.Pulls[0].URL = "file:///etc/passwd"
	if press(m, "o"); opened != "" {
		t.Errorf("opened %q", opened)
	}
}

// What ran in a workflow says so on each page, and has a link to it.
func TestRunsInWorkflows(t *testing.T) {
	t.Parallel()
	m := sample(t, 170, 40)
	place := &journal.Place{Repository: "acme/security", URL: "https://github.com/acme/security/actions/runs/7"}
	runs := sampleRuns()
	there := runs[2]
	there.ID, there.Place, there.Cut = "github-1-1", place, true
	runs = append([]journal.Run{there}, runs...)
	m.hasRead(hasRead{runs: runs, missing: []string{"Only the newest journals are here."}})
	var opened string
	m.Open = func(_ context.Context, address string) { opened = address }
	for key, wanted := range map[string][]string{
		"4": {"acme/shop on GitHub"},
		"6": {"run on GitHub", "Only the newest journals are here.", "in a workflow of acme/security", "A part of its journal is missing"},
		"7": {"acme/billing on GitHub", "Only the newest journals are here."},
		"8": {"By place", "Workflows on GitHub", "This computer", "Only the newest journals are here."},
		"9": {"run on GitHub", "Only the newest journals are here."},
	} {
		press(m, key)
		contains(t, m, wanted...)
	}
	if press(m, "6", "o"); opened != place.URL {
		t.Errorf("opened %q", opened)
	}
	// The same answer from here is still there.
	press(m, "4")
	contains(t, m, "of 16") // 4 answers and 4 more, 4 problems and 3 more, 1 issue

	m.hasRead(hasRead{runs: sampleRuns()})
	press(m, "8")
	lacks(t, m, "By place", "GitHub")
}

func TestProblemsInOwnFiles(t *testing.T) {
	t.Parallel()
	m := sample(t, 140, 40)
	var opened string
	m.Open = func(_ context.Context, address string) { opened = address }
	press(m, "4", "/", "r", "e", "l", "e", "a", "s", "e", "enter", "enter")
	contains(t, m, "Code injection via template expansion", ".github/workflows/release.yml:24", "~/work/acme-web", "o explanation")
	if press(m, "o"); opened != "https://docs.zizmor.sh/audits/#template-injection" {
		t.Errorf("opened %q", opened)
	}
	press(m, "esc", "esc", "/", "3", "f", "1", "c", "enter", "enter")
	contains(t, m, "deploy/old.pem:1", "Revoke it where it was made. It stays in this old commit.")
	lacks(t, m, "o explanation")

	runs := sampleRuns()
	runs[2].Repositories[0].Weaknesses = 900
	m = sample(t, 140, 40)
	press(m, "4")
	lacks(t, m, "There are more of them")
	m.hasRead(hasRead{runs: runs})
	contains(t, m, "There are more of them")
}

func TestCommands(t *testing.T) {
	t.Parallel()
	m := sample(t, 120, 40)
	var started [][]string
	m.Start = func(_ context.Context, args []string, output io.Writer, _ *steer.Control) int {
		started = append(started, args)
		fmt.Fprint(output, "one\ntwo\nleft-pad is vulnerable")
		return len(started) - 1
	}
	press(m, "2", "enter") // a check only reads
	contains(t, m, "$ mendwire check", "left-pad is vulnerable", "✓ Done")

	press(m, "esc", "down", "enter")
	contains(t, m, "Update?", "This changes files in this folder.", "$ mendwire fix", "y yes, start it")
	press(m, "x", "enter", "n") // neither of the first two is a yes
	if len(started) != 1 || m.dialog != nil {
		t.Fatalf("started %q, dialog %v", started, m.dialog)
	}
	press(m, "enter", "y")
	contains(t, m, "▲ Done, and something needs you")
	press(m, "esc", "end", "up", "enter")
	contains(t, m, "It needs tracker.repository in mendwire.yml")
	press(m, "/", "m", "o", "d", "e", "l", "s", "enter", "enter")
	contains(t, m, "✗ Not finished")
	if want := [][]string{{"check"}, {"fix"}, {"models"}}; !slices.EqualFunc(started, want, slices.Equal) {
		t.Errorf("started %q", started)
	}
}

func TestStopping(t *testing.T) {
	t.Parallel()
	begin := func(t *testing.T) (*model, chan tea.Msg) {
		m := sample(t, 120, 40)
		m.Start = func(ctx context.Context, _ []string, _ io.Writer, _ *steer.Control) int {
			<-ctx.Done()
			return 2
		}
		m.page = commandsPage
		_, command := m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
		ended := make(chan tea.Msg, 1)
		go func() { ended <- command() }()
		return m, ended
	}

	m, ended := begin(t)
	contains(t, m, "It has printed nothing yet.", "Working", "x stop")
	press(m, "esc", "down", "enter")
	contains(t, m, "mendwire check is still working")
	press(m, "x", "n")
	if m.job.stopped {
		t.Error("stopped without a yes")
	}
	press(m, "x", "y")
	contains(t, m, "■ stopping check") // while it cleans up
	m.Update(<-ended)
	contains(t, m, "■ Stopped: mendwire check")

	m, ended = begin(t)
	if press(m, "q") {
		t.Error("left without a question")
	}
	contains(t, m, "Stop it and leave?")
	if press(m, "y") {
		t.Error("left before the command had ended")
	}
	contains(t, m, "Stopping the command")
	if _, command := m.Update(<-ended); !follow(m, command) {
		t.Error("it did not leave")
	}

	m, ended = begin(t)
	if press(m, "ctrl+c") || !press(m, "ctrl+c") {
		t.Error("the second ctrl+c has to leave, and the first one asks")
	}
	m.job.stop()
	<-ended
	if m = sample(t, 120, 40); !press(m, "q") {
		t.Error("q did not leave")
	}
}

func TestJournal(t *testing.T) {
	t.Parallel()
	m := sample(t, 120, 40)
	on := 0
	m.Journal = Journal{TurnOn: func() error { on++; return nil }}
	served := 0
	m.Serve = func(context.Context) (Page, error) { served++; return Page{}, errors.New("the page is not installed") }
	m.Init()
	contains(t, m, "Keep a journal?", "no code and no keys")
	m.hasRead(hasRead{})
	press(m, "n", "6")
	contains(t, m, "Press J to turn it on")
	if on != 0 {
		t.Error("the journal is on without a yes")
	}
	press(m, "d", "n")
	if served != 0 {
		t.Error("the dashboard started without the journal")
	}
	press(m, "d", "y")
	contains(t, m, "The dashboard did not start", "the page is not installed")
	if on != 1 || served != 1 || !m.Journal.On {
		t.Errorf("on %d, served %d, %v", on, served, m.Journal.On)
	}
	press(m, "esc")

	m.Journal = Journal{Never: "MENDWIRE_JOURNAL=off turns it off."}
	m.hasRead(hasRead{})
	m.Init()
	contains(t, m, "MENDWIRE_JOURNAL=off")
	press(m, "J", "d")
	contains(t, m, "The dashboard needs the journal")
	m.Journal = Journal{TurnOn: func() error { return errors.New("no space left") }}
	press(m, "J", "y")
	contains(t, m, "The journal is not on: no space left")
}

func TestDashboard(t *testing.T) {
	t.Parallel()
	m := sample(t, 120, 40)
	var opened []string
	m.Open = func(_ context.Context, address string) { opened = append(opened, address) }
	ended := make(chan error, 1)
	page := Page{Address: "http://127.0.0.1:4170/?key=sesame", Ended: ended, Stop: func() { ended <- nil }}
	m.Update(served{page: page})
	contains(t, m, "● dashboard")
	lacks(t, m, "sesame")
	press(m, "d")
	contains(t, m, page.Address, "Do not share it")
	if press(m, "o"); !slices.Equal(opened, []string{page.Address}) {
		t.Errorf("opened %q", opened)
	}
	press(m, "d", "s")
	m.Update(pageEnded{<-ended})
	contains(t, m, "The dashboard is off")
	if m.site != nil {
		t.Error("it is still there")
	}
}

func source(t *testing.T) *dashboard.Source {
	t.Helper()
	return &dashboard.Source{
		Reader: &journal.Reader{Folder: filepath.Join(t.TempDir(), "journal")},
		Access: func(context.Context) []access.Item { return sampleItems() },
		Keys:   func() *access.Keys { return &access.Keys{Getenv: func(string) string { return "" }} },
	}
}

// TestRun goes through a real program, with a pipe in place of a terminal.
func TestRun(t *testing.T) {
	t.Parallel()
	input, keys, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer input.Close()
	var drawn bytes.Buffer
	ran := make(chan string, 1)
	go func() {
		_, _ = io.WriteString(keys, "2\r")
		<-ran
		_, _ = io.WriteString(keys, "q")
	}()
	err = Run(t.Context(), Options{
		Source: source(t), Journal: Journal{On: true}, Commands: sampleCommands(), Input: input, Output: &drawn,
		Start: func(_ context.Context, args []string, _ io.Writer, _ *steer.Control) int { ran <- args[0]; return 0 },
	})
	if err != nil {
		t.Error(err)
	}
	_ = keys.Close()
}

// The one who started it can also end it, even before it is there. Many at once
// make it likely that the end comes first.
func TestAnEarlyEnd(t *testing.T) {
	t.Parallel()
	ctx, stop := context.WithCancel(t.Context())
	stop()
	var all sync.WaitGroup
	for range 64 {
		all.Go(func() {
			for range 10 {
				ended := make(chan error, 1)
				go func() {
					ended <- Run(ctx, Options{Source: source(t), Journal: Journal{On: true}, Input: &bytes.Buffer{}, Output: io.Discard})
				}()
				select {
				case err := <-ended:
					if err != nil {
						t.Error(err)
					}
				case <-time.After(time.Minute):
					t.Error("it goes on")
					return
				}
			}
		})
	}
	all.Wait()
}

func TestOutput(t *testing.T) {
	t.Parallel()
	var out output
	for range mostLines + 5 {
		_, _ = io.WriteString(&out, "line\nha")
		_, _ = io.WriteString(&out, "lf")
	}
	lines, lost := out.all()
	if len(lines) != mostLines+1 || !lost || lines[len(lines)-1] != "half" || lines[0] != "halfline" {
		t.Errorf("%d lines, lost %v, %q … %q", len(lines), lost, lines[0], lines[len(lines)-1])
	}
	_, _ = io.WriteString(&out, strings.Repeat("x", 2*mostPart))
	if lines, _ = out.all(); len(lines[len(lines)-1]) != mostPart {
		t.Errorf("a line without an end keeps %d bytes", len(lines[len(lines)-1]))
	}
}

func TestStill(t *testing.T) {
	t.Parallel()
	m := sample(t, 120, 40)
	for _, still := range []bool{false, true} {
		m.Still = still
		first := shown(m)
		m.frame++
		if moved := shown(m) != first; moved == still {
			t.Errorf("still is %t, and signs move: %t", still, moved)
		}
	}
}

func TestWords(t *testing.T) {
	t.Parallel()
	for got, want := range map[string]string{
		ago(before(0.1), noon): "just now", ago(before(5), noon): "5 min ago", ago(before(300), noon): "5 h ago",
		ago(before(24*60), noon): "1 day ago", ago(before(3*24*60), noon): "3 days ago", ago(time.Time{}, noon): "",
		paid(journal.Total{CostUSD: 1.5}): "$1.50", paid(journal.Total{CostUSD: 1.5, Unknown: true}): "$1.50+", paid(journal.Total{Unknown: true}): "unknown",
		money(0): "$0.00", money(0.004): "$0.0040", money(0.08): "$0.08", money(1234.5): "$1,234.50",
		compact(999): "999", compact(1_500): "1,500", compact(15_400): "15.4K", compact(2_000_000): "2M",
	} {
		if got != want {
			t.Errorf("%q, want %q", got, want)
		}
	}
}
