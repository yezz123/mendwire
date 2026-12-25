package tui

import (
	"fmt"
	"slices"
	"strconv"

	tea "charm.land/bubbletea/v2"

	"github.com/yezz123/mendwire/internal/journal"
	"github.com/yezz123/mendwire/internal/steer"
)

// live lists the agents' jobs of the command that works here, those that wait for a
// yes first. Nobody can steer a command of another terminal.
func (m *model) live() []steer.Seen {
	if !m.job.runs() {
		return nil
	}
	return m.job.control.Jobs()
}

// waiting counts the jobs that need a yes.
func (m *model) waiting() int {
	count := 0
	for _, one := range m.live() {
		if one.State == steer.Waiting {
			count++
		}
	}
	return count
}

// notice tells the person once about each new job that waits.
func (m *model) notice() {
	jobs := m.live()
	for _, one := range jobs {
		if one.State == steer.Waiting && one.ID > m.noticed {
			m.noticed = one.ID
			m.tell(warn, fmt.Sprintf("▲ %s needs your yes. Press %s, and then a", jobTitle(one), pageKey(agentsPage)))
		}
	}
}

func pageKey(page int) string { return strconv.Itoa((page + 1) % 10) }

func jobTitle(one steer.Seen) string {
	title := sentence(kindName(string(one.Kind)))
	if one.Subject != "" {
		title += ": " + one.Subject
	}
	return title
}

// take removes the job of an agent in the journal from those that are left. An agent
// that worked in a workflow is never one of them.
func take(left *[]steer.Seen, one work) *steer.Seen {
	at := slices.IndexFunc(*left, func(seen steer.Seen) bool {
		return one.State == journal.Running && one.place == nil && seen.Work == one.Work && seen.Repository == one.Repository && seen.Subject == one.Subject
	})
	if at < 0 {
		return nil
	}
	found := (*left)[at]
	*left = slices.Delete(slices.Clone(*left), at, at+1)
	return &found
}

func (m *model) jobBadge(one steer.Seen) span {
	switch one.State {
	case steer.Waiting:
		return say(warn, "▲ Needs a yes")
	case steer.Stopping:
		return say(warn, "■ Stopping")
	default:
		return m.badge(string(journal.Running))
	}
}

// jobRow shows a job that has no place in the journal.
func (m *model) jobRow(one steer.Seen) row {
	when := ago(one.Since, m.now)
	if one.State == steer.Waiting {
		when = lasted(m.now, one.Until, m.now) + " left"
	}
	return row{
		id: fmt.Sprintf("job/%d", one.ID), job: &one,
		cells: []span{m.jobBadge(one), say(plain, jobTitle(one)), say(quiet, one.Repository), say(plain, "up to "+money(one.MostUSD)), say(quiet, when)},
		detail: func(width int) []line {
			t := text{width: width}
			t.add(line{loud(plain, jobTitle(one)), say(quiet, "  "+one.Repository)})
			t.say(plain, wants(one))
			t.add(nil)
			t.fact("Cost", say(plain, "up to "+money(one.MostUSD)))
			if one.State == steer.Waiting {
				t.fact("Waits", say(plain, "until "+one.Until.Local().Format("15:04")+". Then the run leaves it out, and its summary says so"))
				t.add(nil, line{say(plain, "Press "), loud(brand, "a"), say(plain, " to answer.")})
			}
			return t.lines
		},
	}
}

// wants says what an agent does in a job.
func wants(one steer.Seen) string {
	where := one.Repository
	switch one.Kind {
	case steer.Question:
		return fmt.Sprintf("An agent reads the code of %s, to find out which vulnerabilities of %s affect it.", where, one.Subject)
	case steer.Code:
		return fmt.Sprintf("An agent reads the code of %s, to find out which mistakes in %s are real.", where, one.Subject)
	case steer.Access:
		return fmt.Sprintf("Agents read the code of %s, to find what strangers can use because a check is missing.", where)
	case steer.Repair:
		return fmt.Sprintf("An agent changes the code of %s in a copy, so that it works with the update of %s. The tests check the change, and nothing goes to GitHub.", where, one.Subject)
	case steer.Workaround:
		return fmt.Sprintf("An agent writes a temporary change for %s in a copy, against %s, which no update resolves. The tests check it, and nothing goes to GitHub.", where, one.Subject)
	case steer.RepairCode:
		return fmt.Sprintf("An agent writes a test for a mistake in %s of %s, and then a change that repairs it, in a copy. The tests and Opengrep check both, and nothing goes to GitHub.", one.Subject, where)
	case steer.Review:
		return fmt.Sprintf("An agent does what people ask for in the pull request of %s that updates %s, in a copy. The tests check it, and nothing goes to GitHub.", where, one.Subject)
	case steer.Plan:
		return "A lead agent decides which jobs of this run come first, and how much each may cost."
	default:
		return "An agent works on " + one.Subject + "."
	}
}

// chosenJob returns the job that the person has chosen on the page of the agents.
func (m *model) chosenJob() *steer.Seen {
	if m.page != agentsPage {
		return nil
	}
	rows := m.rows()
	if len(rows) == 0 {
		return nil
	}
	return rows[m.view().choose(rows)].job
}

// answerJob asks for the yes or the no. The question names the job, because the list
// can change between two keys.
func (m *model) answerJob() {
	one := m.chosenJob()
	if one == nil || one.State != steer.Waiting {
		if m.waiting() == 0 {
			m.tell(quiet, "○ No job waits for your yes")
		} else {
			m.tell(quiet, "○ This one does not wait. Those that need a yes are at the top")
		}
		return
	}
	control, id := m.job.control, one.ID
	reply := func(yes bool, words string) func() tea.Cmd {
		return func() tea.Cmd {
			if control.Answer(id, yes) {
				m.tell(choose(yes, good, quiet), words)
			} else {
				m.tell(warn, "▲ Too late: it does not wait any more")
			}
			return nil
		}
	}
	m.dialog = &dialog{
		sign: say(warn, "▲"), title: jobTitle(*one) + "?",
		text: wants(*one) + "\n\nIt costs up to " + money(one.MostUSD) + ".",
		choices: []choice{
			{"y", "yes, let it work", reply(true, "✓ It may work")}, {"n", "no, leave it out", reply(false, "○ The run leaves it out")}, {"esc", "later", nil},
		},
	}
}

// stopAgent stops one agent, and lets the others go on.
func (m *model) stopAgent() {
	one := m.chosenJob()
	if one == nil || one.State != steer.Working {
		m.tell(quiet, "○ Only an agent of a command that you started here can be stopped, while it works")
		return
	}
	control, id := m.job.control, one.ID
	m.dialog = &dialog{
		sign: say(warn, "■"), title: "Stop this agent?",
		text: jobTitle(*one) + choose(one.Repository != "", " in "+one.Repository, "") + "\n\nThe other agents go on. What this one has cost still counts, and what others have found stays.",
		choices: []choice{{"y", "yes, stop it", func() tea.Cmd {
			if control.Stop(id) {
				m.tell(warn, "■ It ends after its current request")
			} else {
				m.tell(quiet, "○ It has ended already")
			}
			return nil
		}}, {"n", "no", nil}},
	}
}

// tellLead lets the person write to the lead agent.
func (m *model) tellLead() {
	if !m.job.runs() || !m.job.control.Listens() {
		m.tell(warn, "▲ There is no lead to tell something. It works during a run, with plan.enabled in mendwire.yml")
		return
	}
	m.telling, m.words = true, ""
}

func (m *model) typeWords(name, text string) {
	switch name {
	case "enter":
		m.telling = false
		switch {
		case m.words == "":
		case m.job.runs() && m.job.control.Hint(m.words):
			m.tell(good, "✓ The lead reads it before it plans again, after the next job")
		default:
			m.tell(warn, "▲ The lead does not plan any more")
		}
	case "esc":
		m.telling = false
	case "backspace":
		if letters := []rune(m.words); len(letters) > 0 {
			m.words = string(letters[:len(letters)-1])
		}
	case "ctrl+u":
		m.words = ""
	default:
		m.words += clean(text)
	}
}

// writing shows the end of what the person types, so that the cursor is in sight.
func (m *model) writing() line {
	start := line{{text: " "}, loud(brand, "To the lead: ")}
	letters := []rune(m.words)
	for room := m.width - start.width() - 30; len(letters) > 0 && one(plain, string(letters)).width() > max(room, 1); {
		letters = letters[1:]
	}
	return ends(append(start, say(plain, string(letters)), say(brand, "█")), keys(m.hints()), m.width)
}
