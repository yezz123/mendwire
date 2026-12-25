package tui

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/yezz123/mendwire/internal/access"
	"github.com/yezz123/mendwire/internal/dashboard"
	"github.com/yezz123/mendwire/internal/journal"
	"github.com/yezz123/mendwire/internal/report"
	"github.com/yezz123/mendwire/internal/scanner"
)

// page is one of the pages. They have the names of those in the dashboard.
type page struct {
	sign, name, about string
	table             bool // it has rows
	links             bool // which can lead to GitHub
	hub               bool // it shows what GitHub says
}

const (
	overviewPage = iota
	commandsPage
	blockersPage
	triagePage
	pullsPage
	runsPage
	agentsPage
	usagePage
	logsPage
	accessPage

	behind = runsPage // the first page about what is behind the work
)

var pages = []page{
	{sign: "◆", name: "Overview", about: "What Mendwire does, and what waits for you", hub: true},
	{sign: "❯", name: "Commands", about: "Start something", table: true},
	{sign: "▲", name: "Blockers", about: "What waits for you", table: true, links: true, hub: true},
	{sign: "◎", name: "Triage", about: "What is wrong in your projects, and what matters", table: true, links: true},
	{sign: "⇄", name: "Pull requests", about: "What is open on GitHub", table: true, links: true, hub: true},
	{sign: "↻", name: "Runs", about: "The commands, here and in workflows", table: true},
	{sign: "✦", name: "Agents", about: "Who works on what, and how far it is", table: true},
	{sign: "$", name: "Usage", about: "Tokens and what they cost"},
	{sign: "≡", name: "Logs", about: "The messages of the commands", table: true},
	{sign: "⚷", name: "Access", about: "The keys and programs that Mendwire needs", table: true, links: true, hub: true},
}

func (m *model) columns() []column {
	switch m.page {
	case commandsPage:
		return []column{{name: "Command", most: 30}, {name: "What it does", rest: true, drop: 2}, {name: "In a terminal", most: 28, drop: 1}}
	case blockersPage:
		return []column{{name: "What", most: 44}, {name: "Why", rest: true}, {name: "Since", most: 14, drop: 1}}
	case triagePage:
		return []column{{name: "Priority", most: 10}, {name: "Package", rest: true}, {name: "Answer", most: 16, drop: 1}, {name: "Vulnerability", most: 22, drop: 3}, {name: "Repository", most: 26, drop: 2}, {name: "When", most: 14, drop: 4}}
	case pullsPage:
		return []column{{name: "State", most: 24}, {name: "What", rest: true}, {name: "Where", most: 30, drop: 2}, {name: "When", most: 14, drop: 3}}
	case runsPage:
		return []column{{name: "State", most: 10}, {name: "Command", most: 30}, {name: "What came out", rest: true, drop: 1}, {name: "Cost", most: 10, right: true, drop: 3}, {name: "Time", most: 12, right: true, drop: 4}, {name: "Started", most: 14, drop: 2}}
	case agentsPage:
		return []column{{name: "State", most: 13}, {name: "Job", rest: true}, {name: "Repository", most: 26, drop: 2}, {name: "Cost", most: 12, right: true, drop: 1}, {name: "Started", most: 16, drop: 3}}
	case logsPage:
		return []column{{name: "Time", most: 12}, {name: "Level", most: 9}, {name: "Message", rest: true}, {name: "Command", most: 20, drop: 1}}
	case accessPage:
		return []column{{name: "State", most: 15}, {name: "What", most: 34}, {name: "About", rest: true, drop: 1}}
	}
	return nil
}

// rows returns what the page shows, after the search.
func (m *model) rows() []row {
	search := m.view().search
	rows := m.allRows()
	if m.page == commandsPage { // they are in the same order as found
		rows = nil
		for _, command := range m.found(search) {
			rows = append(rows, m.commandRow(command))
		}
		return rows
	}
	if search != "" {
		rows = slices.DeleteFunc(rows, func(r row) bool { return !r.matches(search) })
	}
	return unique(rows)
}

func (m *model) allRows() []row {
	switch m.page {
	case blockersPage:
		return m.blockerRows()
	case triagePage:
		return m.triageRows()
	case pullsPage:
		return m.pullRows()
	case runsPage:
		return m.runRows()
	case agentsPage:
		return m.agentRows()
	case logsPage:
		return m.logRows()
	case accessPage:
		return m.accessRows()
	}
	return nil
}

// badge is like the one for a state that stands still, but turns while it runs.
func (m *model) badge(word string) span {
	found := badge(word)
	if word == string(journal.Running) {
		found.text = m.spin() + strings.TrimPrefix(found.text, states[word].sign)
	}
	return found
}

func (m *model) spin() string {
	if m.Still {
		return "…"
	}
	signs := []rune(spinner)
	return string(signs[m.frame%len(signs)])
}

// found lists the commands that match a search.
func (m *model) found(search string) []Command {
	return slices.DeleteFunc(slices.Clone(m.Commands), func(c Command) bool { return !m.commandRow(c).matches(search) })
}

func (m *model) commandRow(command Command) row {
	name, about := say(plain, command.Sign+" "+command.Name), say(quiet, command.About)
	if command.Missing != "" {
		name.tone, about = quiet, say(quiet, command.Missing)
	}
	if m.job.runs() && command.line() == m.job.command.line() {
		name = say(busy, m.spin()+" "+command.Name)
	}
	return row{
		id: command.line(), name: command.Name, group: command.Group, cells: []span{name, about, say(brand, command.line())}, more: command.About,
		detail: func(width int) []line {
			t := text{width: width}
			t.say(plain, command.About)
			t.add(nil)
			t.fact("Command", say(brand, command.line()))
			if command.Asks != "" {
				t.item(say(warn, "▲"), plain, command.Asks)
			} else {
				t.item(say(good, "✓"), plain, "It only reads, and starts at once.")
			}
			if command.Missing != "" {
				t.item(say(warn, "○"), warn, command.Missing)
			}
			return t.lines
		},
	}
}

func (m *model) blockerRows() []row {
	rows := make([]row, 0, len(m.blockers))
	for _, blocker := range m.blockers {
		sign, group := say(warn, "● "+blocker.Title), "Can wait"
		if blocker.Stops {
			sign, group = say(bad, "✗ "+blocker.Title), "Stops work"
		}
		rows = append(rows, row{
			id: strings.Join([]string{string(blocker.Kind), blocker.Title, blocker.Text}, "|"), name: blocker.Title, group: group, link: blocker.Link, more: blocker.Fix,
			cells: []span{sign, say(plain, blocker.Text), say(quiet, ago(blocker.Since, m.now))},
			detail: func(width int) []line {
				t := text{width: width}
				t.say(plain, blocker.Text)
				if blocker.Fix != "" {
					t.item(say(brand, "→"), brand, blocker.Fix)
				}
				t.add(nil)
				t.fact("From", say(plain, string(blocker.Kind)))
				if from := m.run(blocker.Run); from != nil {
					t.fact("Command", say(plain, name(*from)+", "+ago(from.Started, m.now)))
				}
				t.fact("On GitHub", say(plain, blocker.Link))
				return t.lines
			},
		})
	}
	return rows
}

func (m *model) run(id string) *journal.Run {
	index := slices.IndexFunc(m.runs, func(r journal.Run) bool { return r.ID == id })
	if index < 0 {
		return nil
	}
	return &m.runs[index]
}

func name(run journal.Run) string {
	return strings.TrimSpace("mendwire " + run.Start.Command + " " + run.Start.Project)
}

// answer is the last word about a vulnerability.
type answer struct {
	journal.Answer
	at    time.Time
	place *journal.Place
}

var priorities = []string{"critical", "high", "medium", "low", "unknown"}

// answers returns the last answer about each vulnerability of each project, the
// most urgent first. The runs are the newest first. An answer from a workflow does
// not replace one of this computer.
func answers(runs []dashboard.Run) []answer {
	var found []answer
	seen := map[string]bool{}
	for _, run := range runs {
		for _, one := range run.Answers {
			one.Repository = cmp.Or(one.Repository, run.Start.Project)
			key := strings.Join([]string{away(run.Place), one.Repository, one.Package, one.Vulnerability, strings.Join(one.Versions, ",")}, "|")
			if !seen[key] {
				seen[key] = true
				found = append(found, answer{one, run.Started, run.Place})
			}
		}
	}
	rank := func(a answer) int {
		if index := slices.Index(priorities, a.Priority); index >= 0 {
			return index
		}
		return len(priorities)
	}
	slices.SortStableFunc(found, func(a, b answer) int { return rank(a) - rank(b) })
	return found
}

func (m *model) triageRows() []row {
	var rows []row
	for _, one := range answers(m.activity.Runs) {
		versions := strings.Join(one.Versions, ", ")
		rows = append(rows, row{
			id: "answer|" + away(one.place) + "|" + one.Repository + "|" + one.Package + "|" + one.Vulnerability + "|" + versions, group: "Answers of the agents", more: one.Reason,
			cells: []span{badge(one.Priority), say(plain, one.Package+" "+versions), badge(one.Verdict), say(quiet, one.Vulnerability), say(quiet, cmp.Or(one.Repository, "this folder")+away(one.place)), say(quiet, ago(one.at, m.now))},
			detail: func(width int) []line {
				t := text{width: width}
				t.say(plain, cmp.Or(one.Reason, "The agent gave no reason."))
				for _, proof := range one.Proof {
					t.item(say(good, "✓"), quiet, proof)
				}
				t.add(nil)
				t.fact("Answer", badge(one.Verdict))
				if one.Verdict == "affected" && one.Reach != "" {
					t.fact("Reach", say(plain, map[string]string{"easy": "easy to reach", "hard": "hard to reach"}[one.Reach]))
				}
				t.fact("Priority", badge(one.Priority))
				t.fact("Vulnerability", say(plain, one.Vulnerability))
				t.fact("Repository", say(plain, one.Repository))
				t.ran(one.place)
				return t.lines
			},
		})
	}
	for _, one := range m.activity.Weaknesses {
		rows = append(rows, m.weaknessRow(one))
	}
	if m.activity.More {
		none := say(plain, "")
		rows = append(rows, row{
			id: "more", name: "More problems", group: groupWeaknesses, cells: []span{say(quiet, "–"), say(plain, "There are more of them"), none, none, none, none},
			detail: func(width int) []line { return wrap(plain, "The report of the command has all of them.", width) },
		})
	}
	for _, issue := range m.hub.Issues {
		rows = append(rows, row{
			id: "issue|" + issue.URL + issue.Title, name: fmt.Sprintf("%s#%d", issue.Repository, issue.Number), group: "Open issues", link: issue.URL,
			cells: []span{say(busy, fmt.Sprintf("#%d", issue.Number)), say(plain, issue.Title), say(plain, ""), say(plain, ""), say(quiet, issue.Repository), say(quiet, ago(issue.Created, m.now))},
			detail: func(width int) []line {
				t := text{width: width}
				t.say(plain, issue.Title)
				t.add(nil)
				t.fact("Opened", say(plain, ago(issue.Created, m.now)))
				t.fact("On GitHub", say(plain, issue.URL))
				return t.lines
			},
		})
	}
	return rows
}

const groupWeaknesses = "Problems in your own files"

func (m *model) weaknessRow(one dashboard.Weakness) row {
	where := one.File
	if one.Line > 0 {
		where += fmt.Sprintf(":%d", one.Line)
	}
	return row{
		id: strings.Join([]string{"weakness", away(one.Place), one.Repository, one.ID(), one.Commit, where}, "|"), name: one.ID(), group: groupWeaknesses, link: one.URL, more: one.Commit,
		cells: []span{badge(one.Severity.String()), say(plain, where+"  "+one.Title), say(plain, ""), say(quiet, one.ID()), say(quiet, one.Repository+away(one.Place)), say(quiet, ago(one.Seen, m.now))},
		detail: func(width int) []line {
			t := text{width: width}
			t.say(plain, sentence(one.Title))
			if one.Tool == scanner.Gitleaks {
				t.item(say(brand, "→"), brand, "Revoke it where it was made. "+choose(one.Commit == "", "Then take it out of the file.", "It stays in this old commit.")+" Mendwire never shows it.")
			}
			t.add(nil)
			t.fact("Where", say(plain, where))
			t.fact("Commit", say(plain, one.Commit))
			t.fact("Severity", badge(one.Severity.String()))
			t.fact("Rule", say(plain, one.ID()))
			t.fact("Repository", say(plain, one.Repository))
			t.fact("Folder", say(plain, one.Folder))
			t.fact("Explained", say(plain, one.URL))
			return t.lines
		},
	}
}

func (m *model) pullRows() []row {
	var rows []row
	for _, problem := range m.hub.Problems {
		rows = append(rows, row{
			id: "problem|" + problem, group: "GitHub did not answer everything",
			cells:  []span{badge("failed"), say(plain, problem), say(plain, ""), say(plain, "")},
			detail: func(width int) []line { return wrap(plain, problem, width) },
		})
	}
	for _, pull := range m.hub.Pulls {
		where := fmt.Sprintf("%s#%d", pull.Repository, pull.Number)
		rows = append(rows, row{
			id: "pull|" + where, name: where, group: "Open pull requests", link: pull.URL,
			cells: []span{m.badge(string(pull.Checks)), say(plain, pull.Title), say(quiet, where), say(quiet, ago(pull.Created, m.now))},
			detail: func(width int) []line {
				t := text{width: width}
				t.say(plain, pull.Title)
				t.add(nil)
				t.fact("Checks", m.badge(string(pull.Checks)))
				if pull.Draft {
					t.fact("Draft", say(plain, "yes, because something needs a look first"))
				}
				t.fact("Opened", say(plain, ago(pull.Created, m.now)))
				t.fact("On GitHub", say(plain, pull.URL))
				return t.lines
			},
		})
	}
	for _, run := range m.activity.Runs {
		if run.Start.Command == "run" && run.State != journal.Running {
			for _, update := range run.Updates {
				rows = append(rows, m.updateRow(update, run.Started))
			}
			break // only the last one counts
		}
	}
	for _, run := range m.hub.Workflows {
		rows = append(rows, row{
			id: "workflow|" + run.URL + run.Started.String(), group: "Workflow runs", link: run.URL,
			cells: []span{m.badge(string(run.State)), say(plain, run.Name), say(quiet, run.Repository), say(quiet, ago(run.Started, m.now))},
			detail: func(width int) []line {
				t := text{width: width}
				t.say(plain, run.Title)
				t.add(nil)
				t.fact("State", m.badge(string(run.State)))
				t.fact("Started", say(plain, ago(run.Started, m.now)+", by "+run.Event))
				t.fact("Time", say(plain, lasted(run.Started, run.Ended, m.now)))
				t.fact("On GitHub", say(plain, run.URL))
				return t.lines
			},
		})
	}
	return rows
}

func versions(update journal.Update) string {
	if update.To == "" {
		return strings.TrimSpace(update.Package + " " + update.From)
	}
	return fmt.Sprintf("%s %s → %s", update.Package, update.From, update.To)
}

func (m *model) updateRow(update journal.Update, at time.Time) row {
	return row{
		id: "update|" + update.Repository + update.Ecosystem + update.Package, group: "Updates of the last run", more: update.Reason,
		cells: []span{badge(update.Status), say(plain, versions(update)), say(quiet, update.Repository), say(quiet, ago(at, m.now))},
		detail: func(width int) []line {
			t := text{width: width}
			t.say(plain, update.Reason)
			t.fact("Update", say(plain, versions(update)))
			t.fact("Result", badge(update.Status))
			tests := func(word string) span {
				if word == "" {
					return say(quiet, "– Not run")
				}
				return badge(word)
			}
			t.fact("Tests before", tests(update.TestsBefore))
			t.fact("Tests after", tests(update.TestsAfter))
			if update.Agent {
				t.fact("Agent", say(plain, "it helped with this update"))
			}
			t.fact("Closes", say(plain, strings.Join(update.Vulnerabilities, ", ")))
			return t.lines
		},
	}
}

// away ends a text about something that did not happen on this computer.
func away(place *journal.Place) string {
	if place == nil {
		return ""
	}
	return " on GitHub"
}

// workflow is the address of the run on GitHub, if it was one.
func workflow(place *journal.Place) string {
	if place == nil {
		return ""
	}
	return place.URL
}

func (t *text) ran(place *journal.Place) {
	if place != nil {
		t.fact("On GitHub", say(plain, "in a workflow of "+place.Repository+": "+place.URL))
	}
}

func command(run dashboard.Run) string {
	return strings.TrimSpace(run.Start.Command+" "+run.Start.Project) + away(run.Place)
}

// outcome sums up what a command did.
func outcome(run dashboard.Run) string {
	var parts []string
	add := func(number int, noun string) {
		if number > 0 {
			parts = append(parts, report.Count(number, noun))
		}
	}
	findings, weaknesses := 0, 0
	for _, repository := range run.Repositories {
		findings += repository.Findings
		weaknesses += repository.Weaknesses
	}
	add(len(run.Repositories), "repository")
	add(findings, "vulnerability")
	add(weaknesses, "problem")
	add(len(run.Updates), "update")
	add(len(run.Pulls), "pull request")
	add(len(run.Works), "job")
	add(run.Warnings, "warning")
	return strings.Join(parts, ", ")
}

func (m *model) runRows() []row {
	rows := make([]row, 0, len(m.activity.Runs))
	for _, run := range m.activity.Runs {
		cost := say(quiet, "–")
		if run.Total.CostUSD > 0 || run.Total.Unknown {
			cost = say(plain, paid(run.Total))
		}
		rows = append(rows, row{
			id: run.ID, more: run.Error, link: workflow(run.Place),
			cells: []span{
				m.badge(string(run.State)), say(plain, command(run)), say(quiet, outcome(run)),
				cost, say(plain, lasted(run.Started, run.Ended, m.now)), say(quiet, ago(run.Started, m.now)),
			},
			detail: func(width int) []line { return m.runDetail(run, width) },
		})
	}
	return rows
}

func (m *model) runDetail(run dashboard.Run, width int) []line {
	t := text{width: width}
	t.add(line{loud(plain, name(run.Run)), say(quiet, "  version "+run.Start.Version+", "+run.Started.Local().Format("Jan 2, 15:04"))})
	if run.Error != "" {
		t.item(say(bad, "✗"), bad, run.Error)
	}
	if run.Cut {
		t.item(say(warn, "!"), warn, "A part of its journal is missing here, because it was too long or cannot be true.")
	}
	t.ran(run.Place)
	if len(run.Repositories) > 0 {
		t.title("Repositories")
	}
	for _, repository := range run.Repositories {
		if repository.Error != "" {
			t.item(say(bad, "✗"), plain, repository.Name+": "+repository.Error)
			continue
		}
		facts := []string{report.Count(repository.Findings, "vulnerability"), fmt.Sprintf("%d urgent", repository.Urgent), report.Count(repository.Updates, "update")}
		if repository.Weaknesses > 0 {
			facts = append(facts, report.Count(repository.Weaknesses, "problem")+" in its own files")
		}
		if repository.Waiting > 0 {
			facts = append(facts, report.Count(repository.Waiting, "question")+" without an answer")
		}
		if repository.Later > 0 {
			facts = append(facts, report.Count(repository.Later, "update")+" for the next run")
		}
		sign := say(good, "✓")
		if repository.Urgent > 0 {
			sign = say(warn, "▲")
		}
		t.item(sign, plain, repository.Name+": "+strings.Join(facts, ", "))
		for _, problem := range repository.Problems {
			t.item(say(plain, "  "), warn, problem)
		}
	}
	if len(run.Updates) > 0 {
		t.title("Updates")
	}
	for _, update := range run.Updates {
		sign := badge(update.Status)
		sign.text, _, _ = strings.Cut(sign.text, " ")
		t.item(sign, plain, update.Repository+": "+versions(update)+choose(update.Reason != "", ", "+update.Reason, ""))
	}
	if len(run.Pulls) > 0 {
		t.title("Pull requests")
	}
	for _, pull := range run.Pulls {
		sign := badge(pull.Status)
		sign.text, _, _ = strings.Cut(sign.text, " ")
		t.item(sign, plain, strings.Join(slices.DeleteFunc([]string{pull.Repository + ": " + pull.Package, pull.Status, pull.URL, pull.Reason}, func(s string) bool { return s == "" }), ", "))
	}
	if len(run.Logs) > 0 {
		t.title("Messages")
	}
	for _, message := range run.Logs {
		sign := badge(message.Level)
		sign.text, _, _ = strings.Cut(sign.text, " ")
		t.item(sign, plain, message.Message+values(message.Log))
	}
	return t.lines
}

func values(log journal.Log) string {
	var text strings.Builder
	for _, value := range log.Values {
		text.WriteString("  " + value.Name + "=" + value.Text)
	}
	return text.String()
}

// work is a job of the agents, and the command that it belongs to.
type work struct {
	journal.WorkState
	run   string
	place *journal.Place
}

// works returns all jobs, what runs now first and then the newest.
func works(runs []dashboard.Run) []work {
	var found []work
	for _, run := range runs {
		for _, one := range run.Works {
			found = append(found, work{one, run.ID, run.Place})
		}
	}
	slices.SortStableFunc(found, func(a, b work) int {
		if a.State != b.State && (a.State == journal.Running || b.State == journal.Running) {
			return choose(a.State == journal.Running, -1, 1)
		}
		return b.Started.Compare(a.Started)
	})
	return found
}

func (w work) title() string {
	if w.Subject == "" {
		return kindName(w.Kind)
	}
	return kindName(w.Kind) + ": " + w.Subject
}

func (w work) runner() string {
	return cmp.Or(map[string]string{"agent": "one agent", "team": "a team of agents", "claude": "Claude Code"}[w.Runs], w.Runs)
}

// meter shows how much of something is gone.
func meter(part, whole float64, cells int) (gone, left string) {
	filled := 0
	if whole > 0 {
		filled = min(max(int(part/whole*float64(cells)+0.5), 0), cells)
	}
	if part > 0 {
		filled = max(filled, 1)
	}
	return strings.Repeat("━", filled), strings.Repeat("─", cells-filled)
}

func (m *model) agentRows() []row {
	left := m.live()
	var known []row
	for _, one := range works(m.activity.Runs) {
		job, state := take(&left, one), m.badge(string(one.State))
		if job != nil {
			state = m.jobBadge(*job)
		}
		known = append(known, row{
			id: fmt.Sprintf("%s/%d", one.run, one.Work), more: one.Model + " " + one.Error, link: workflow(one.place), job: job,
			cells:  []span{state, say(plain, one.title()), say(quiet, one.Repository+away(one.place)), say(plain, paid(one.Total)), say(quiet, ago(one.Started, m.now))},
			detail: func(width int) []line { return m.workDetail(one, width) },
		})
	}
	rows := make([]row, 0, len(left)+len(known))
	for _, one := range left { // what waits for the person comes first
		rows = append(rows, m.jobRow(one))
	}
	return append(rows, known...)
}

func (m *model) workDetail(one work, width int) []line {
	t := text{width: width}
	t.add(line{loud(plain, one.title()), say(quiet, "  "+one.Repository+away(one.place))})
	t.say(quiet, "By "+one.runner()+" with "+modelName(one.Model))
	if one.Error != "" {
		t.item(say(bad, "✗"), bad, one.Error)
	}
	t.add(nil)
	t.fact("Cost", say(plain, paid(one.Total)))
	t.fact("Time", say(plain, lasted(one.Started, one.Ended, m.now)))
	t.fact("Tokens", say(plain, compact(tokens(one.Total))), say(quiet, fmt.Sprintf(", %s of them known already", compact(one.Total.Usage.Cached))))
	t.fact("Requests", say(plain, compact(one.Total.Turns)))
	if one.Maps.Answers > 0 {
		t.fact("Map answers", say(plain, compact(one.Maps.Answers)))
	}
	t.ran(one.place)
	if len(one.Agents) == 0 {
		return t.lines
	}
	t.title("Agents")
	most := 0
	for _, agent := range one.Agents {
		most = max(most, tokens(agent.Total))
	}
	for _, agent := range one.Agents {
		gone, left := meter(float64(tokens(agent.Total)), float64(most), 8)
		more := ""
		if width >= 60 {
			more = ", " + report.Count(agent.Tools, "tool") + choose(agent.Last != "", ", last "+agent.Last, "")
		}
		t.add(append(fit(line{say(brand, "✦ "), say(plain, agent.Name)}, 16), say(brand, gone), say(edge, left),
			say(plain, fmt.Sprintf(" %6s tokens", compact(tokens(agent.Total)))), say(quiet, "  "+paid(agent.Total)), say(quiet, more)))
	}
	return t.lines
}

func tokens(total journal.Total) int { return total.Usage.Input + total.Usage.Output }

func (m *model) logRows() []row {
	rows := make([]row, 0, len(m.lines))
	for _, message := range m.lines {
		level := strings.ToLower(message.Level)
		if m.onlyWarnings && (level == "info" || level == "debug") {
			continue
		}
		at := message.Time.Local()
		clock := at.Format("15:04:05")
		if at.YearDay() != m.now.Local().YearDay() || at.Year() != m.now.Local().Year() {
			clock = at.Format("Jan 2 15:04")
		}
		rows = append(rows, row{
			id: message.Run + "|" + message.Time.String() + "|" + message.Message, name: "Message", link: workflow(message.Place),
			cells: []span{
				say(quiet, clock), badge(level), say(choose(level == "error", bad, plain), message.Message+values(message.Log)), say(quiet, message.Command+away(message.Place)),
			},
			detail: func(width int) []line {
				t := text{width: width}
				t.item(badge(level), plain, message.Message)
				t.add(nil)
				for _, value := range message.Values {
					t.fact(value.Name, say(plain, value.Text))
				}
				t.fact("Command", say(plain, "mendwire "+message.Command))
				t.ran(message.Place)
				t.fact("Time", say(plain, at.Format("Jan 2, 15:04:05")))
				return t.lines
			},
		})
	}
	return rows
}

var groupNames = map[access.Group]string{
	access.OnGitHub:     "GitHub",
	access.Repositories: "Repositories of mendwire.yml",
	access.Models:       "Models for the agents",
	access.Programs:     "Programs on this computer",
}

func (m *model) accessRows() []row {
	rows := make([]row, 0, len(m.items))
	for _, item := range m.items {
		rows = append(rows, row{
			id: string(item.Group) + "|" + item.Name, group: cmp.Or(groupNames[item.Group], string(item.Group)), link: item.Link, more: item.Fix,
			cells: []span{badge(string(item.State)), say(plain, item.Name), say(quiet, item.Text)},
			detail: func(width int) []line {
				t := text{width: width}
				t.say(plain, sentence(item.Text)+".")
				if item.Fix != "" {
					t.item(say(brand, "→"), brand, item.Fix)
				}
				t.add(nil)
				t.fact("More", say(plain, item.Link))
				return t.lines
			},
		})
	}
	return rows
}

// nothing explains a page without rows.
func (m *model) nothing() (title, text string) {
	switch {
	case m.view().search != "":
		return "Nothing matches", "Press esc to see everything again."
	case m.page == logsPage && m.onlyWarnings:
		return "No warnings", "Press w to see all messages."
	case !m.Journal.On && slices.Contains([]int{triagePage, runsPage, agentsPage, logsPage}, m.page):
		return "The journal is off", cmp.Or(m.Journal.Never, "This page shows what commands write into it. Press J to turn it on.")
	case m.asked.IsZero() && pages[m.page].hub:
		return m.spin() + " Asking GitHub", ""
	}
	switch m.page {
	case blockersPage:
		return "✓ Nothing waits for you", "Problems with access, runs, updates and pull requests show up here."
	case triagePage:
		return "Nothing here yet", "The answers of the agents show up here, and the secrets, unsafe settings and mistakes in your files. Start Triage or a check on the page Commands."
	case pullsPage:
		if m.hub.Repositories == 0 {
			return "No mendwire.yml here", "Start Mendwire in the folder with your mendwire.yml, or name the file with --config. Then this page shows the pull requests of its repositories."
		}
		return "No open pull requests", "`mendwire publish` opens them for the updates of the last run."
	case runsPage, logsPage:
		return "Nothing yet", "Start something on the page Commands, or in another terminal. It shows up here."
	case agentsPage:
		return "No agent has worked yet", "Agents find out if a vulnerability affects a project, and repair updates that break the tests. Turn on triage or agent in mendwire.yml."
	}
	return "Nothing here", ""
}
