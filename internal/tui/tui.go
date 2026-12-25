// Package tui shows what Mendwire does on this computer in a terminal, and starts
// its commands. It is for people. Scripts use the commands themselves, which work
// the same without it.
//
// It reads from the same source as the dashboard. It never holds a key of a model
// or of GitHub, and starts only the commands it was given, with their own limits.
// What changes something or costs money needs a yes first.
package tui

import (
	"context"
	"io"
	"slices"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/yezz123/mendwire/internal/access"
	"github.com/yezz123/mendwire/internal/dashboard"
	"github.com/yezz123/mendwire/internal/journal"
	"github.com/yezz123/mendwire/internal/report"
	"github.com/yezz123/mendwire/internal/steer"
)

// Options connect the screen to the rest of Mendwire.
type Options struct {
	Source   *dashboard.Source
	Version  string
	Place    string // the folder it works in, for people
	Config   string // the configuration file, or "" without one
	Still    bool   // whether signs must not move
	Journal  Journal
	Commands []Command
	// Start runs a command as if a person had typed it, and returns its exit code. With
	// the control, the person can steer its agents.
	Start func(ctx context.Context, args []string, output io.Writer, control *steer.Control) int
	// Serve starts the dashboard, and Open shows a page in the browser.
	Serve func(ctx context.Context) (Page, error)
	Open  func(ctx context.Context, address string)

	Input  io.Reader
	Output io.Writer
}

// Journal says whether commands write down what they do.
type Journal struct {
	On bool
	// Never says why nobody can turn it on here.
	Never string
	// TurnOn starts it, once a person has agreed.
	TurnOn func() error
}

// Command is something that a person can start.
type Command struct {
	Args  []string // what follows "mendwire"
	Group string
	Sign  string
	Name  string
	About string
	// Asks says what a person agrees to. Without it, the command only reads and
	// starts at once.
	Asks string
	// Missing says why it cannot work here.
	Missing string
}

func (c Command) line() string { return "mendwire " + strings.Join(c.Args, " ") }

// Page is a dashboard that runs.
type Page struct {
	Address string // with the key that opens it
	Stop    func()
	Ended   <-chan error
}

// Run shows the screen until the person leaves.
func Run(ctx context.Context, options Options) error {
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	program := tea.NewProgram(newModel(ctx, options),
		tea.WithInput(options.Input), tea.WithOutput(options.Output), tea.WithoutSignalHandler())
	// A signal ends it like a person does, so that the terminal is as it was. Quit
	// would lose one that comes before the start, and Send waits for it.
	defer context.AfterFunc(ctx, func() { program.Send(tea.Quit()) })()
	_, err := program.Run()
	return err
}

// The messages that the screen gets.
type (
	tick    time.Time
	hasRead struct {
		runs    []journal.Run
		missing []string
		err     error
	}
	hasAsked struct {
		items []access.Item
		hub   dashboard.Hub
	}
	served struct {
		page Page
		err  error
	}
	pageEnded struct{ err error }
	jobEnded  struct{ code int }
)

const (
	calm   = time.Second // between two looks at the journal
	lively = 125 * time.Millisecond
	stale  = time.Minute // when GitHub is asked again
	short  = 6 * time.Second
)

type model struct {
	Options
	ctx           context.Context
	theme         theme
	width, height int
	now           time.Time
	frame         int // of the spinner

	page   int
	views  []view
	typing bool // a search
	help   *view
	dialog *dialog

	reading  bool
	read     time.Time
	problem  string // with the journal
	runs     []journal.Run
	activity dashboard.Activity
	lines    []dashboard.Line
	blockers []dashboard.Blocker

	asking bool
	asked  time.Time // zero until the first answer
	items  []access.Item
	hub    dashboard.Hub

	job     *job
	noticed int // the last job of an agent that the person was told about
	telling bool
	words   string // for the lead
	leaving bool
	site    *Page
	serving bool

	note      span
	noteUntil time.Time

	onlyWarnings bool
	byTokens     bool
	period       int
}

// job is the command that a person has started last.
type job struct {
	command Command
	output  *output
	control *steer.Control
	started time.Time
	ended   time.Time // zero while it runs
	code    int
	stop    context.CancelFunc
	stopped bool // by the person
	scroll  int  // lines from the end
}

func (j *job) runs() bool { return j != nil && j.ended.IsZero() }

// dialog is a question, or something to know.
type dialog struct {
	sign    span
	title   string
	text    string
	command string
	choices []choice
}

type choice struct {
	key, name string
	do        func() tea.Cmd // nil only closes the dialog
}

func newModel(ctx context.Context, options Options) *model {
	return &model{
		Options: options, ctx: ctx, theme: newTheme(true), views: make([]view, len(pages)), now: time.Now(), period: 1,
	}
}

// Init implements tea.Model.
func (m *model) Init() tea.Cmd {
	if !m.Journal.On && m.Journal.Never == "" {
		m.askForJournal(nil)
	}
	return tea.Batch(tea.RequestBackgroundColor, m.look(), m.ask(false), m.wait())
}

func (m *model) wait() tea.Cmd {
	pause := calm
	if m.busy() {
		pause = lively
	}
	return tea.Tick(pause, func(at time.Time) tea.Msg { return tick(at) })
}

// busy says whether something on the screen moves.
func (m *model) busy() bool {
	return m.job.runs() || m.asking || m.serving || slices.ContainsFunc(m.runs, func(run journal.Run) bool { return run.State == journal.Running })
}

// look reads the journal again.
func (m *model) look() tea.Cmd {
	if m.reading {
		return nil
	}
	m.reading = true
	source := m.Source
	return func() tea.Msg {
		runs, missing, err := source.Runs()
		return hasRead{runs, missing, err}
	}
}

// ask asks GitHub again, and looks for what is missing here.
func (m *model) ask(anew bool) tea.Cmd {
	if m.asking {
		return nil
	}
	m.asking = true
	ctx, source := m.ctx, m.Source
	return func() tea.Msg {
		found := make(chan dashboard.Hub, 1)
		go func() { found <- source.OnGitHub(ctx, anew) }()
		items := source.Items(ctx, anew)
		return hasAsked{items, <-found}
	}
}

// Update implements tea.Model.
func (m *model) Update(message tea.Msg) (tea.Model, tea.Cmd) {
	switch message := message.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = message.Width, message.Height
	case tea.BackgroundColorMsg:
		m.theme = newTheme(message.IsDark())
	case tea.KeyPressMsg:
		return m, m.press(message.Key())
	case tea.PasteMsg:
		switch {
		case m.telling:
			m.words += clean(message.Content)
		case m.typing:
			m.search(m.view().search + clean(message.Content))
		}
	case tick:
		return m, m.tick(time.Time(message))
	case hasRead:
		m.hasRead(message)
	case hasAsked:
		m.asking, m.asked, m.items, m.hub = false, m.now, message.items, message.hub
		m.count()
	case served:
		return m, m.served(message)
	case pageEnded:
		m.site = nil
		if message.err != nil {
			m.tell(bad, "✗ The dashboard stopped: "+message.err.Error())
		} else {
			m.tell(quiet, "○ The dashboard is off")
		}
	case jobEnded:
		return m, m.jobEnded(message.code)
	}
	return m, nil
}

func (m *model) tick(at time.Time) tea.Cmd {
	m.now, m.frame = at, m.frame+1
	m.notice()
	commands := []tea.Cmd{m.wait()}
	if at.Sub(m.read) >= calm {
		commands = append(commands, m.look())
	}
	// Only a page that shows GitHub asks for it again.
	if pages[m.page].hub && !m.asked.IsZero() && at.Sub(m.asked) >= stale {
		commands = append(commands, m.ask(false))
	}
	return tea.Batch(commands...)
}

func (m *model) hasRead(found hasRead) {
	m.reading, m.read, m.problem = false, m.now, ""
	if found.err != nil {
		m.problem = found.err.Error()
		return
	}
	m.runs = found.runs
	m.activity = dashboard.Summarize(m.Version, found.runs, time.Local)
	m.activity.Missing = found.missing
	m.lines = dashboard.Lines(found.runs)
	m.count()
}

// count finds what waits for the person.
func (m *model) count() {
	m.blockers = dashboard.Blockers(m.runs, m.items, m.hub, m.now)
}

func (m *model) view() *view { return &m.views[m.page] }

// tell shows a message at the bottom for a moment.
func (m *model) tell(t tone, text string) {
	m.note, m.noteUntil = say(t, text), m.now.Add(short)
}

// begin starts a command, once the person has agreed to what it does.
func (m *model) begin(command Command) tea.Cmd {
	switch {
	case m.job.runs():
		m.tell(warn, "▲ "+m.job.command.line()+" is still working. Stop it with x, or wait")
		return nil
	case command.Missing != "":
		m.tell(warn, "▲ "+command.Missing)
		return nil
	case command.Asks != "":
		m.dialog = &dialog{
			sign: say(brand, command.Sign), title: command.Name + "?", text: command.Asks, command: command.line(),
			choices: []choice{{"y", "yes, start it", func() tea.Cmd { return m.start(command) }}, {"n", "no", nil}},
		}
		return nil
	}
	return m.start(command)
}

func (m *model) start(command Command) tea.Cmd {
	ctx, stop := context.WithCancel(m.ctx)
	m.job = &job{command: command, output: &output{}, control: steer.New(true), started: time.Now(), stop: stop}
	m.now, m.noticed = m.job.started, 0
	m.page = commandsPage
	m.view().open = true
	run, written, control := m.Start, m.job.output, m.job.control
	return func() tea.Msg {
		defer stop()
		return jobEnded{run(ctx, command.Args, written, control)}
	}
}

func (m *model) jobEnded(code int) tea.Cmd {
	m.now = time.Now()
	m.job.ended, m.job.code = m.now, code
	if m.leaving {
		return tea.Quit
	}
	if m.page != commandsPage || !m.view().open {
		sign := m.job.result()
		m.tell(sign.tone, sign.text+": "+m.job.command.line()+". Press 2 and v to read it")
	}
	return tea.Batch(m.look(), m.ask(true)) // it may have changed something on GitHub
}

// result says how a command is doing, with a sign.
func (j *job) result() span {
	switch {
	case j.runs() && j.stopped:
		return say(warn, "■ Stopping")
	case j.runs():
		return say(busy, "◐ Working")
	case j.stopped:
		return say(warn, "■ Stopped")
	case j.code == 0:
		return say(good, "✓ Done")
	case j.code == 1:
		return say(warn, "▲ Done, and something needs you")
	default:
		return say(bad, "✗ Not finished")
	}
}

func (m *model) stopJob() {
	if !m.job.runs() || m.job.stopped {
		return
	}
	m.dialog = &dialog{
		sign: say(warn, "■"), title: "Stop it?", text: "What it has done so far stays.", command: m.job.command.line(),
		choices: []choice{{"y", "yes, stop it", func() tea.Cmd {
			m.job.stopped = true
			m.job.stop()
			return nil
		}}, {"n", "no", nil}},
	}
}

func (m *model) leave() tea.Cmd {
	if !m.job.runs() {
		return tea.Quit
	}
	m.dialog = &dialog{
		sign: say(warn, "■"), title: "Stop it and leave?", text: "This command still works. It ends when you leave.", command: m.job.command.line(),
		choices: []choice{{"y", "yes, stop it and leave", func() tea.Cmd {
			m.leaving, m.job.stopped = true, true
			m.job.stop() // jobEnded then leaves, once it has cleaned up
			return nil
		}}, {"n", "no, stay", nil}},
	}
	return nil
}

// askForJournal explains the journal, and goes on with something when the person
// turns it on.
func (m *model) askForJournal(next func() tea.Cmd) {
	m.dialog = &dialog{
		sign: say(brand, "≡"), title: "Keep a journal?",
		text: "These pages show what Mendwire writes down in a journal: names, numbers, messages, and the answers of the agents. " +
			"There are no prompts in it, no code and no keys. It stays on this computer, for 90 days.\n\n" +
			"You can turn it off again with `mendwire dashboard --forget`.",
		choices: []choice{{"y", "yes, turn it on", func() tea.Cmd {
			if err := m.Journal.TurnOn(); err != nil {
				m.tell(bad, "✗ The journal is not on: "+err.Error())
				return nil
			}
			m.Journal.On = true
			m.tell(good, "✓ The journal is on")
			if next != nil {
				return next()
			}
			return nil
		}}, {"n", "not now", nil}},
	}
}

// dashboard starts the page in the browser, or shows where it is.
func (m *model) dashboard() tea.Cmd {
	switch {
	case m.serving:
		return nil
	case m.Journal.Never != "":
		m.tell(warn, "▲ The dashboard needs the journal. "+m.Journal.Never)
		return nil
	case !m.Journal.On:
		m.askForJournal(m.serve)
		return nil
	case m.site == nil:
		return m.serve()
	}
	site := m.site
	m.dialog = &dialog{
		sign: say(good, "●"), title: "The dashboard is on",
		text: "Only this computer can open it, with this address. Do not share it.\n\n" + site.Address,
		choices: []choice{
			{"o", "open it", func() tea.Cmd { return m.browse(site.Address) }},
			{"s", "stop it", func() tea.Cmd {
				site.Stop()
				return nil
			}},
			{"esc", "back", nil},
		},
	}
	return nil
}

func (m *model) serve() tea.Cmd {
	m.serving = true
	ctx, start := m.ctx, m.Serve
	return func() tea.Msg {
		page, err := start(ctx)
		return served{page, err}
	}
}

func (m *model) served(answer served) tea.Cmd {
	m.serving = false
	if answer.err != nil {
		m.dialog = &dialog{sign: say(bad, "✗"), title: "The dashboard did not start", text: answer.err.Error(), choices: []choice{{"esc", "back", nil}}}
		return nil
	}
	m.site = &answer.page
	m.tell(good, "● The dashboard is on. Press d for its address")
	ended := answer.page.Ended
	return tea.Batch(m.browse(answer.page.Address), func() tea.Msg { return pageEnded{<-ended} })
}

// browse opens a page in the browser. The addresses come from GitHub's answers,
// where only those on GitHub pass, or from the dashboard here.
func (m *model) browse(address string) tea.Cmd {
	ctx, open := m.ctx, m.Open
	return func() tea.Msg {
		open(ctx, address)
		return nil
	}
}

func (m *model) follow(link string) tea.Cmd {
	if !strings.HasPrefix(link, "https://") {
		m.tell(quiet, "○ There is no page for this")
		return nil
	}
	m.tell(quiet, "↗ "+report.Shorten(link, 80))
	return m.browse(link)
}
