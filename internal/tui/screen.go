package tui

import (
	"cmp"
	"fmt"
	"slices"
	"strconv"
	"strings"

	tea "charm.land/bubbletea/v2"

	"github.com/yezz123/mendwire/internal/dashboard"
	"github.com/yezz123/mendwire/internal/report"
)

const (
	leastWidth, leastHeight = 40, 12
	wideMenu, slimMenu      = 22, 6
)

// View implements tea.Model.
func (m *model) View() tea.View {
	view := tea.NewView(m.theme.paint(m.screen()))
	view.AltScreen = true
	view.WindowTitle = "Mendwire"
	return view
}

// screen draws everything, as wide and as high as the terminal.
func (m *model) screen() []line {
	if m.width <= 0 || m.height <= 0 {
		return nil
	}
	if m.width < leastWidth || m.height < leastHeight {
		lines := window(wrap(plain, "Please make this window larger. Press q to leave.", m.width), new(int), m.width, m.height)
		return fill(lines, m.width, m.height)
	}
	rule := one(edge, strings.Repeat("─", m.width))
	lines := []line{m.header(), rule}
	height := m.height - 4
	menu := 0
	switch {
	case m.width >= 100:
		menu = wideMenu
	case m.width >= 60:
		menu = slimMenu
	default:
		lines[1] = m.tabs()
	}
	width := m.width - menu
	if menu > 0 {
		width -= 3
	} else {
		width -= 2
	}
	body := fill(m.content(width, height), width, height)
	if menu > 0 {
		body = beside(0, fill(m.menu(menu, height), menu, height), column1(one(edge, "│ "), height), body)
	} else {
		body = beside(0, column1(line{{text: " "}}, height), body)
	}
	for i := range body {
		body[i] = fit(body[i], m.width)
	}
	lines = append(append(lines, body...), rule, m.footer())
	if m.dialog != nil {
		m.over(lines, m.drawDialog())
	}
	return lines
}

// fill makes a block exactly this large.
func fill(lines []line, width, height int) []line {
	filled := make([]line, height)
	for i := range filled {
		var content line
		if i < len(lines) {
			content = lines[i]
		}
		filled[i] = fit(content, width)
	}
	return filled
}

func column1(l line, height int) []line {
	lines := make([]line, height)
	for i := range lines {
		lines[i] = l
	}
	return lines
}

// over draws a block in the middle of the others.
func (m *model) over(lines, block []line) {
	if len(block) == 0 {
		return
	}
	width := block[0].width()
	left, top := max((m.width-width)/2, 0), max((len(lines)-len(block))/2, 0)
	for i, row := range block {
		if at := top + i; at < len(lines) {
			whole := append(cut(lines[at], 0, left), row...)
			lines[at] = fit(append(whole, cut(lines[at], left+width, m.width)...), m.width)
		}
	}
}

func (m *model) header() line {
	start := line{{text: " "}, loud(brand, "Mendwire"), say(quiet, " "+report.Shorten(m.Version, 14)+"  "), say(plain, m.Place)}
	if m.Config != "" {
		start = append(start, say(quiet, "  "+m.Config))
	}
	var end line
	add := func(part span) { end = append(end, part, span{text: "  "}) }
	if m.job != nil {
		part, name := m.job.result(), m.job.command.Args[0]
		sign, _, _ := strings.Cut(part.text, " ")
		switch {
		case !m.job.runs():
			part.text = sign + " " + name
		case m.job.stopped:
			part.text = sign + " stopping " + name
		default:
			part.text = m.spin() + " " + name + " " + lasted(m.job.started, m.job.ended, m.now)
		}
		add(part)
	}
	if count := m.waiting(); count > 0 {
		add(loud(warn, fmt.Sprintf("▲ %d for your yes", count)))
	}
	switch {
	case m.serving:
		add(say(busy, m.spin()+" dashboard"))
	case m.site != nil:
		add(say(good, "● dashboard"))
	}
	if m.asking {
		add(say(quiet, m.spin()+" GitHub"))
	}
	return ends(start, end, m.width)
}

// tabs replace the menu when there is no room beside the page.
func (m *model) tabs() line {
	var signs line
	for i, page := range pages {
		sign := say(quiet, " "+page.sign+" ")
		if i == m.page {
			sign = loud(brand, "["+page.sign+"]")
		}
		signs = append(signs, sign)
	}
	return fit(signs, m.width)
}

func (m *model) menu(width, height int) []line {
	var lines []line
	wide := width == wideMenu
	if wide && height >= len(pages)+13 {
		for _, row := range drawLogo() {
			lines = append(lines, append(line{{text: "   "}}, row...))
		}
		lines = append(lines, nil)
	}
	roomy := height >= len(pages)+4
	title := func(words string) {
		if wide && roomy {
			lines = append(lines, one(quiet, "  "+words))
		}
	}
	title("Work")
	for i, page := range pages {
		if i == behind && roomy {
			lines = append(lines, nil)
			title("Behind it")
		}
		key := say(quiet, fmt.Sprintf(" %d ", (i+1)%10))
		sign, label := say(quiet, page.sign), say(plain, " "+page.name)
		mark := span{text: " "}
		if i == m.page {
			mark, sign.tone, label = span{text: "▌", tone: brand}, brand, loud(plain, " "+page.name)
		}
		item := line{mark, key, sign}
		if wide {
			item = ends(append(item, label), append(line{m.number(i)}, span{text: " "}), width)
		}
		if i == m.page {
			item = fit(item, width)
			for j := range item {
				item[j].lit = true
			}
		}
		lines = append(lines, item)
	}
	return lines
}

// number is what a page has for a person.
func (m *model) number(page int) span {
	switch page {
	case blockersPage:
		if len(m.blockers) > 0 {
			return loud(choose(m.blockers[0].Stops, bad, warn), strconv.Itoa(len(m.blockers))) // what stops work comes first
		}
	case pullsPage:
		if len(m.hub.Pulls) > 0 {
			return say(quiet, strconv.Itoa(len(m.hub.Pulls)))
		}
	case commandsPage:
		if m.job.runs() {
			return say(busy, m.spin())
		}
	case agentsPage:
		if count := m.waiting(); count > 0 {
			return loud(warn, strconv.Itoa(count))
		}
		if all := works(m.activity.Runs); len(all) > 0 && all[0].State == "running" {
			return say(busy, m.spin())
		}
	}
	return say(plain, "")
}

func (m *model) footer() line {
	if m.telling {
		return m.writing()
	}
	if m.typing {
		return ends(line{{text: " "}, loud(brand, "/"), say(plain, m.view().search), say(brand, "█")}, keys(m.hints()), m.width)
	}
	if m.leaving {
		return fit(one(warn, " "+m.spin()+" Stopping the command. Press ctrl+c to leave at once"), m.width)
	}
	if m.now.Before(m.noteUntil) {
		return fit(line{{text: " "}, m.note}, m.width)
	}
	end := keys([]hint{{"?", "help"}, {"q", "leave"}})
	hints := m.hints()
	for len(hints) > 0 && keys(hints).width()+end.width()+3 > m.width {
		hints = hints[:len(hints)-1]
	}
	return ends(append(line{{text: " "}}, keys(hints)...), append(end, span{text: " "}), m.width)
}

func keys(hints []hint) line {
	var found line
	for i, hint := range hints {
		if i > 0 {
			found = append(found, span{text: "  "})
		}
		found = append(found, loud(brand, hint.key), say(quiet, " "+hint.does))
	}
	return found
}

func (m *model) drawDialog() []line {
	width := min(m.width-4, 72)
	inside := width - 4
	t := text{width: inside}
	t.add(nil)
	t.say(plain, m.dialog.text)
	if m.dialog.command != "" {
		t.add(nil, line{say(quiet, "$ "), say(brand, m.dialog.command)})
	}
	var options []hint
	for _, choice := range m.dialog.choices {
		options = append(options, hint{choice.key, choice.name})
	}
	if room := m.height - 4 - 2; len(t.lines) > room { // the keys always show
		t.lines = t.lines[:max(room, 0)]
	}
	t.add(nil, keys(options))
	return box(brand, line{m.dialog.sign, {text: " "}, loud(plain, m.dialog.title)}, t.lines, width, 0)
}

// content draws the page.
func (m *model) content(width, height int) []line {
	if m.help != nil {
		head := line{loud(brand, "?"), loud(plain, " Help")}
		return append([]line{head, nil}, window(m.helpText(width), &m.help.scroll, width, height-2)...)
	}
	page, v := pages[m.page], m.view()
	head := line{loud(brand, page.sign), loud(plain, " "+page.name), say(quiet, "  "+page.about)}
	if m.problem != "" {
		head = append(head[:2:2], say(bad, "  ✗ The journal cannot be read: "+m.problem))
	} else if len(m.activity.Missing) > 0 && slices.Contains([]int{runsPage, agentsPage, usagePage, logsPage}, m.page) {
		head = append(head[:2:2], say(warn, "  ! "+strings.Join(m.activity.Missing, " ")))
	}
	height -= 2
	if !page.table {
		lines := m.overview(width)
		if m.page == usagePage {
			lines = m.usage(width)
		}
		return append([]line{fit(head, width), nil}, window(lines, &v.scroll, width, height)...)
	}
	if m.page == commandsPage && v.open {
		return append([]line{fit(head, width), nil}, m.jobOutput(width, height)...)
	}

	rows := m.rows()
	if v.search != "" || m.typing {
		head = append(head[:2:2], say(brand, "  / "+v.search))
	}
	if len(rows) == 0 {
		title, about := m.nothing()
		t := text{width: min(width-4, 72)}
		t.add(nil, line{loud(plain, title)})
		t.say(quiet, about)
		lines := []line{fit(head, width), nil}
		for _, row := range t.lines {
			lines = append(lines, append(line{{text: "  "}}, row...))
		}
		return lines
	}
	at := v.choose(rows)
	place := say(quiet, fmt.Sprintf("%d of %s", at+1, compact(len(rows))))
	lines := []line{ends(head, line{place}, width), nil}
	if v.open {
		title := line{say(plain, cmp.Or(rows[at].title(), page.name))}
		return append(lines, box(edge, title, window(rows[at].detail(width-4), &v.scroll, width-4, height-2), width, height)...)
	}
	details := 0
	if height >= 14 {
		details = min(max(height*2/5, 7), 14)
	}
	list := table(m.columns(), rows, v, width, height-details)
	if details == 0 {
		return append(lines, list...)
	}
	lines = append(lines, fill(list, width, height-details)...)
	title := line{say(quiet, cmp.Or(rows[at].title(), page.name))}
	found := rows[at].detail(width - 4)
	if len(found) > details-2 {
		found = append(found[:details-3:details-3], line{loud(brand, "⏎"), say(quiet, fmt.Sprintf(" %d more lines", len(found)-details+3))})
	}
	return append(lines, box(edge, title, found, width, details)...)
}

// title names a row for its details.
func (r row) title() string {
	if r.name != "" {
		return r.name
	}
	for i, cell := range r.cells {
		if i > 0 && cell.text != "" { // the first one is the state
			return cell.text
		}
	}
	return ""
}

// jobOutput shows what the last command has printed. It follows the end, unless
// the person has gone up.
func (m *model) jobOutput(width, height int) []line {
	result := m.job.result()
	if m.job.runs() && !m.job.stopped {
		result.text = m.spin() + " Working"
	}
	head := line{say(quiet, "$ "), say(brand, m.job.command.line())}
	lines := []line{ends(head, line{result, say(quiet, " · "+lasted(m.job.started, m.job.ended, m.now))}, width), one(edge, strings.Repeat("─", width))}
	height -= len(lines)

	printed, lost := m.job.output.all()
	var shown []line
	enough := m.job.scroll + height // from the end, because only that much can show
	for i := len(printed) - 1; i >= 0 && len(shown) < enough; i-- {
		part := wrap(plain, printed[i], width)
		slices.Reverse(part)
		shown = append(shown, part...)
	}
	if lost && len(shown) < enough {
		shown = append(shown, one(quiet, "… the lines before are gone"))
	}
	if len(shown) == 0 {
		shown = append(shown, one(quiet, choose(m.job.runs(), "It has printed nothing yet.", "It printed nothing.")))
	}
	m.job.scroll = max(min(m.job.scroll, len(shown)-height), 0)
	shown = shown[m.job.scroll:min(m.job.scroll+height, len(shown))]
	slices.Reverse(shown)
	return append(lines, shown...)
}

func (m *model) overview(width int) []line {
	usage := m.activity.Usage
	week := sum(between(usage, lastDays(m.now, 7)))
	before := sum(between(usage, lastDays(m.now.AddDate(0, 0, -7), 7)))
	stops := 0
	for _, blocker := range m.blockers {
		if blocker.Stops {
			stops++
		}
	}
	failing := 0
	for _, pull := range m.hub.Pulls {
		if pull.Checks == dashboard.ChecksFailed {
			failing++
		}
	}
	waiting := say(quiet, "Nothing stops work")
	if stops > 0 {
		waiting = say(bad, fmt.Sprintf("%d %s work", stops, choose(stops == 1, "stops", "stop")))
	}
	pulls, checks := loud(plain, strconv.Itoa(len(m.hub.Pulls))), say(quiet, "No failed checks")
	switch {
	case m.asked.IsZero():
		pulls, checks = loud(quiet, m.spin()), say(quiet, "Asking GitHub")
	case m.hub.Repositories == 0:
		checks = say(quiet, "No mendwire.yml here")
	case failing > 0:
		checks = say(bad, fmt.Sprintf("%d with failed checks", failing))
	}
	change := func(before string, nothing bool) span {
		return say(quiet, "Before that: "+choose(nothing, "nothing", before))
	}
	tiles := [][]line{
		{{say(warn, "▲"), say(quiet, " Waiting for you")}, {loud(plain, strconv.Itoa(len(m.blockers)))}, {waiting}},
		{{say(busy, "⇄"), say(quiet, " Open pull requests")}, {pulls}, {checks}},
		{{say(brand, "$"), say(quiet, " Cost in 7 days")}, {loud(plain, paid(week))}, {change(money(before.CostUSD), before.CostUSD == 0)}},
		{{say(good, "✦"), say(quiet, " Tokens in 7 days")}, {loud(plain, compact(tokens(week)))}, {change(compact(tokens(before)), tokens(before) == 0)}},
	}
	across := choose(width >= 104, 4, choose(width >= 52, 2, 1))
	room := (width - (across - 1)) / across
	var lines []line
	for i := 0; i < len(tiles); i += across {
		var blocks [][]line
		for j, tile := range tiles[i : i+across] {
			wide := room
			if j == across-1 { // the last one gets what is left
				wide = width - (across-1)*(room+1)
			}
			blocks = append(blocks, box(edge, tile[0], tile[1:], wide, 0))
		}
		lines = append(lines, beside(1, blocks...)...)
	}

	pairs := [][2]func(int) []line{{m.waits, m.atWork}, {m.costs, m.lastRuns}}
	for _, pair := range pairs {
		if width < 90 {
			lines = append(append(lines, pair[0](width)...), pair[1](width)...)
			continue
		}
		half := (width - 1) / 2
		left, right := pair[0](half), pair[1](width-1-half)
		high := max(len(left), len(right))
		lines = append(lines, beside(1, stretch(left, high), stretch(right, high))...)
	}
	return lines
}

// stretch makes a box higher.
func stretch(lines []line, height int) []line {
	for len(lines) < height {
		last := len(lines) - 1
		empty := append(line{{text: "│", tone: edge}}, fit(nil, lines[last].width()-2)...)
		lines = append(lines[:last:last], append(empty, span{text: "│", tone: edge}), lines[last])
	}
	return lines
}

func (m *model) waits(width int) []line {
	t := text{width: width - 4}
	for _, blocker := range m.blockers[:min(len(m.blockers), 4)] {
		t.add(fit(line{choose(blocker.Stops, say(bad, "✗ "), say(warn, "● ")), say(plain, blocker.Title)}, t.width),
			fit(line{say(quiet, "  "+cmp.Or(blocker.Fix, blocker.Text))}, t.width))
	}
	switch more := len(m.blockers) - 4; {
	case len(m.blockers) == 0 && m.asked.IsZero():
		t.say(quiet, m.spin()+" Looking")
	case len(m.blockers) == 0:
		t.say(good, "✓ Nothing waits for you")
	case more > 0:
		t.add(line{loud(brand, "3"), say(quiet, fmt.Sprintf(" shows %d more", more))})
	}
	return box(edge, line{say(quiet, "Waiting for you")}, t.lines, width, 0)
}

func (m *model) atWork(width int) []line {
	t := text{width: width - 4}
	all := works(m.activity.Runs)
	title := "Last work of the agents"
	switch {
	case len(all) == 0:
		t.say(quiet, "No agent has worked yet. Agents work when triage or repairs are on in mendwire.yml.")
	default:
		if all[0].State == "running" {
			title = m.spin() + " Agents at work"
		}
		for _, one := range m.workDetail(all[0], t.width) {
			t.add(fit(one, t.width))
		}
	}
	return box(edge, line{say(quiet, title)}, t.lines, width, 0)
}

const bars = "▁▂▃▄▅▆▇█"

func (m *model) costs(width int) []line {
	days := lastDays(m.now, 14)
	t := text{width: width - 4}
	costs, most, whole := make([]float64, len(days)), 0.0, 0.0
	for i, day := range days {
		costs[i] = sum(between(m.activity.Usage, []string{day})).CostUSD
		most, whole = max(most, costs[i]), whole+costs[i]
	}
	if most == 0 {
		t.say(quiet, "Nothing cost money in these days. Checks and updates are free. Only agents use tokens.")
		return box(edge, line{say(quiet, "Cost by day")}, t.lines, width, 0)
	}
	const high = 5
	wide := max(min(t.width/len(days)-1, 5), 1)
	for level := high - 1; level >= 0; level-- {
		var bar line
		for _, cost := range costs {
			eighths := int(cost/most*high*8+0.5) - level*8
			if cost > 0 && level == 0 {
				eighths = max(eighths, 1)
			}
			sign := " "
			if eighths > 0 {
				sign = string([]rune(bars)[min(eighths, 8)-1])
			}
			bar = append(bar, say(petal, strings.Repeat(sign, wide)), span{text: " "})
		}
		t.add(bar)
	}
	t.add(line{say(quiet, "14 days: "), say(plain, money(whole)), say(quiet, ", at most "+money(most)+" in one")})
	return box(edge, line{say(quiet, "Cost by day")}, t.lines, width, 0)
}

func (m *model) lastRuns(width int) []line {
	t := text{width: width - 4}
	for _, run := range m.activity.Runs[:min(len(m.activity.Runs), 6)] {
		start := line{m.badge(string(run.State))}
		start = append(fit(start, 11), say(plain, command(run)))
		t.add(ends(start, line{say(quiet, ago(run.Started, m.now))}, t.width))
	}
	if len(t.lines) == 0 {
		t.say(quiet, choose(m.Journal.On, "Nothing yet. Press 2 to start something.", "The journal is off, so nothing shows here."))
	}
	return box(edge, line{say(quiet, "Last commands")}, t.lines, width, 0)
}
