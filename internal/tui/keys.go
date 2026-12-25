package tui

import (
	"slices"
	"strings"

	tea "charm.land/bubbletea/v2"

	"github.com/yezz123/mendwire/internal/steer"
)

// hint is a key, and what it does here.
type hint struct{ key, does string }

// press handles one key.
func (m *model) press(key tea.Key) tea.Cmd {
	name := key.String()
	if m.job.runs() {
		m.job.control.Here()
	}
	switch {
	case name == "ctrl+c" && (m.dialog != nil || m.leaving): // whoever presses it again means it
		return tea.Quit
	case name == "ctrl+c":
		return m.leave()
	case name == "ctrl+z":
		return tea.Suspend
	case m.leaving:
		return nil
	case m.dialog != nil:
		return m.answer(name)
	case m.telling:
		m.typeWords(name, key.Text)
		return nil
	case m.typing:
		m.typeSearch(name, key.Text)
		return nil
	case m.help != nil:
		if slices.Contains([]string{"?", "esc", "q", "enter"}, name) {
			m.help = nil
			return nil
		}
		m.help.scroll += m.step(name)
		return nil
	}
	if command, done := m.anywhere(name); done {
		return command
	}
	return m.pressHere(name)
}

// answer picks a choice of the dialog.
func (m *model) answer(name string) tea.Cmd {
	choices := m.dialog.choices
	index := slices.IndexFunc(choices, func(c choice) bool { return c.key == strings.ToLower(name) })
	if index < 0 {
		if name == "esc" || name == "q" {
			m.dialog = nil
		}
		return nil
	}
	m.dialog = nil
	if do := choices[index].do; do != nil {
		return do()
	}
	return nil
}

// anywhere handles the keys that work on every page.
func (m *model) anywhere(name string) (command tea.Cmd, done bool) {
	if at := strings.Index("1234567890", name); at >= 0 && len(name) == 1 {
		m.show(at)
		return nil, true
	}
	switch name {
	case "tab", "right", "l":
		m.show((m.page + 1) % len(pages))
	case "shift+tab", "left", "h":
		m.show((m.page + len(pages) - 1) % len(pages))
	case "?":
		m.help = &view{}
	case "q":
		return m.leave(), true
	case "d":
		return m.dashboard(), true
	case "x":
		m.stopJob()
	case "r":
		m.tell(quiet, "↻ Asking GitHub again")
		return tea.Batch(m.look(), m.ask(true)), true
	case "J":
		if !m.Journal.On && m.Journal.Never == "" {
			m.askForJournal(nil)
		}
	default:
		return nil, false
	}
	return nil, true
}

func (m *model) show(page int) {
	m.page = page
	m.view().open = page == commandsPage && m.view().open && m.job != nil
}

// step says how far a key moves.
func (m *model) step(name string) int {
	half := max(m.height/2, 1)
	switch name {
	case "up", "k":
		return -1
	case "down", "j":
		return 1
	case "pgup", "ctrl+u", "ctrl+b":
		return -half
	case "pgdown", "ctrl+d", "ctrl+f", "space":
		return half
	case "home", "g":
		return -1 << 30
	case "end", "G":
		return 1 << 30
	}
	return 0
}

// pressHere handles the keys that depend on the page.
func (m *model) pressHere(name string) tea.Cmd {
	v := m.view()
	if by := m.step(name); by != 0 {
		switch {
		case m.page == commandsPage && v.open:
			m.job.scroll = max(m.job.scroll-by, 0) // it counts from the end
		case v.open || !pages[m.page].table:
			v.scroll += by // window keeps it in range
		default:
			v.scroll = 0
			v.move(m.rows(), by)
		}
		return nil
	}
	switch name {
	case "esc", "backspace":
		if !v.open {
			v.search = ""
		}
		v.open, v.scroll = false, 0
	case "/":
		if pages[m.page].table && !v.open {
			m.typing = true
		}
	case "enter":
		return m.enter(v)
	case "o":
		if rows := m.rows(); len(rows) > 0 {
			return m.follow(rows[v.choose(rows)].link)
		}
	case "v":
		if m.page == commandsPage && m.job != nil {
			v.open = true
		}
	case "w":
		if m.page == logsPage {
			m.onlyWarnings = !m.onlyWarnings
		}
	case "a":
		if m.page == agentsPage {
			m.answerJob()
		}
	case "s":
		if m.page == agentsPage {
			m.stopAgent()
		}
	case "t":
		switch m.page {
		case usagePage:
			m.byTokens = !m.byTokens
		case agentsPage:
			m.tellLead()
		}
	case "p":
		if m.page == usagePage {
			m.period = (m.period + 1) % len(periods)
		}
	}
	return nil
}

func (m *model) enter(v *view) tea.Cmd {
	rows := m.rows()
	if len(rows) == 0 || v.open {
		return nil
	}
	at := v.choose(rows)
	if m.page != commandsPage {
		v.id, v.open, v.scroll = rows[at].id, true, 0
		return nil
	}
	command := m.found(v.search)[at]
	if m.job.runs() && command.line() == m.job.command.line() {
		v.open = true
		return nil
	}
	return m.begin(command)
}

func (m *model) search(text string) {
	v := m.view()
	*v = view{search: text}
}

func (m *model) typeSearch(name, text string) {
	search := m.view().search
	switch name {
	case "enter", "down", "tab":
		m.typing = false
	case "esc":
		m.typing = false
		m.search("")
	case "backspace":
		if letters := []rune(search); len(letters) > 0 {
			m.search(string(letters[:len(letters)-1]))
		}
	case "ctrl+u":
		m.search("")
	default:
		if text != "" {
			m.search(search + clean(text))
		}
	}
}

// hints lists the keys that work now, the most useful first.
func (m *model) hints() []hint {
	v := m.view()
	var hints []hint
	switch {
	case m.telling:
		return []hint{{"⏎", "send"}, {"esc", "back"}}
	case m.typing:
		return []hint{{"⏎", "done"}, {"esc", "clear"}}
	case m.help != nil:
		return []hint{{"↑↓", "read"}, {"esc", "back"}}
	case m.page == commandsPage && v.open:
		hints = append(hints, hint{"↑↓", "read"}, hint{"esc", "back"})
	case v.open:
		hints = append(hints, hint{"↑↓", "read"}, hint{"esc", "back"})
	case m.page == commandsPage:
		hints = append(hints, hint{"↑↓", "move"}, hint{"⏎", "start"})
		if m.job != nil {
			hints = append(hints, hint{"v", "output"})
		}
		hints = append(hints, hint{"/", "search"})
	case pages[m.page].table:
		hints = append(hints, hint{"↑↓", "move"}, hint{"⏎", "open"}, hint{"/", "search"})
	default:
		hints = append(hints, hint{"↑↓", "read"})
	}
	if pages[m.page].links {
		if rows := m.rows(); len(rows) > 0 && rows[v.choose(rows)].link != "" {
			link := rows[v.choose(rows)].link
			hints = append(hints, hint{"o", choose(strings.HasPrefix(link, "https://github.com/"), "GitHub", "explanation")})
		}
	}
	if one := m.chosenJob(); one != nil {
		switch one.State {
		case steer.Waiting:
			hints = slices.Insert(hints, 0, hint{"a", "answer"})
		case steer.Working:
			hints = append(hints, hint{"s", "stop this agent"})
		default: // somebody has stopped it already
		}
	}
	switch m.page {
	case agentsPage:
		if m.job.runs() && m.job.control.Listens() {
			hints = append(hints, hint{"t", "tell the lead"})
		}
	case logsPage:
		hints = append(hints, hint{"w", choose(m.onlyWarnings, "all", "only warnings")})
	case usagePage:
		hints = append(hints, hint{"t", choose(m.byTokens, "cost", "tokens")}, hint{"p", "period"})
	}
	if m.job.runs() {
		hints = append(hints, hint{"x", "stop"})
	}
	return append(hints, hint{"d", "dashboard"}, hint{"r", "again"})
}

func choose[T any](first bool, a, b T) T {
	if first {
		return a
	}
	return b
}

// helpText explains every key.
func (m *model) helpText(width int) []line {
	t := text{width: width}
	part := func(title string, hints ...hint) {
		t.title(title)
		for _, hint := range hints {
			t.add(append(fit(line{loud(brand, hint.key)}, 12), say(plain, hint.does)))
		}
	}
	part("Go around",
		hint{"1 to 9, 0", "a page"}, hint{"tab", "the next page"}, hint{"↑ ↓", "move, or read on"},
		hint{"⏎", "open, or start"}, hint{"esc", "back"}, hint{"g G", "the first and the last"})
	part("Do something",
		hint{"/", "search in a list"}, hint{"o", "open it in your browser"}, hint{"r", "ask GitHub again"},
		hint{"d", "turn on the dashboard in your browser, or show its address"}, hint{"x", "stop the command that works"},
		hint{"v", "the output of the last command, on the page Commands"}, hint{"w", "only warnings, on the page Logs"},
		hint{"t p", "cost or tokens, and the period, on the page Usage"}, hint{"q", "leave"})
	part("Steer the agents of a command that you started here, on the page Agents",
		hint{"a", "say yes or no to a job that waits for you"}, hint{"s", "stop one agent, and let the others go on"},
		hint{"t", "tell the lead something about the plan of the run"})
	t.title("Good to know")
	t.item(say(good, "✓"), plain, "Looking around changes nothing. What changes something or costs money asks you first.")
	t.item(say(good, "✓"), plain, "Commands that you start here do the same as in a terminal, with the limits of your mendwire.yml.")
	t.item(say(good, "✓"), plain, "When you leave, the command that works and the dashboard stop.")
	return t.lines
}
