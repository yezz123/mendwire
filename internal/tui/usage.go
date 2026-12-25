package tui

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/yezz123/mendwire/internal/dashboard"
	"github.com/yezz123/mendwire/internal/journal"
	"github.com/yezz123/mendwire/internal/report"
)

// periods are the days that the page about usage can show.
var periods = []int{7, 14, 30, 90}

// lastDays names the days until this one, as the journal does.
func lastDays(until time.Time, number int) []string {
	days := make([]string, number)
	for i := range days {
		days[i] = until.Local().AddDate(0, 0, i-number+1).Format(time.DateOnly)
	}
	return days
}

func between(usage []dashboard.Usage, days []string) []dashboard.Usage {
	var found []dashboard.Usage
	for _, row := range usage {
		if row.Day >= days[0] && row.Day <= days[len(days)-1] {
			found = append(found, row)
		}
	}
	return found
}

func sum(usage []dashboard.Usage) journal.Total {
	var total journal.Total
	for _, row := range usage {
		total.Add(row.Total)
	}
	return total
}

// models lists the models in the order in which they came, so that each keeps
// its color when the period changes.
func models(usage []dashboard.Usage) []string {
	var names []string
	for _, row := range usage {
		if !slices.Contains(names, row.Model) {
			names = append(names, row.Model)
		}
	}
	return names
}

func colorOf(names []string, model string) tone {
	return min(chart+tone(max(slices.Index(names, model), 0)), chartRest)
}

func (m *model) usage(width int) []line {
	measure, show := func(t journal.Total) float64 { return t.CostUSD }, money
	if m.byTokens {
		measure = func(t journal.Total) float64 { return float64(tokens(t)) }
		show = func(number float64) string { return compact(int(number)) }
	}
	days := lastDays(m.now, periods[m.period])
	usage := between(m.activity.Usage, days)
	names := models(m.activity.Usage)
	t := text{width: width}
	total := sum(usage)
	t.add(line{
		loud(plain, paid(total)), say(quiet, " and "), loud(plain, compact(tokens(total))), say(quiet, fmt.Sprintf(" tokens in the last %d days", len(days))),
	})
	if len(usage) == 0 {
		t.add(nil)
		t.say(quiet, choose(m.Journal.On, "No agent has worked in these days. Checks and updates are free. Only agents use tokens.", "The journal is off, so nobody counts. Press J to turn it on."))
		return t.lines
	}

	if total.Unknown {
		t.say(quiet, "A model without a price cost more than this. Add its price to mendwire.yml, under providers.")
	}

	type group struct {
		title string
		key   func(dashboard.Usage) string
	}
	groups := []group{
		{"By model", func(u dashboard.Usage) string { return u.Model }},
		{"By kind of work", func(u dashboard.Usage) string { return u.Kind }},
	}
	if slices.ContainsFunc(usage, func(u dashboard.Usage) bool { return u.GitHub }) {
		groups = append(groups, group{"By place", func(u dashboard.Usage) string { return choose(u.GitHub, "Workflows on GitHub", "This computer") }})
	}
	for _, group := range groups {
		t.title(group.title)
		t.add(m.shares(usage, group.key, measure, names, group.title == "By model", width)...)
	}

	t.title(choose(m.byTokens, "Tokens by day", "Cost by day"))
	most := 0.0
	for _, day := range days {
		most = max(most, measure(sum(between(usage, []string{day}))))
	}
	room := max(width-22, 8)
	for _, day := range slices.Backward(days) {
		rows := between(usage, []string{day})
		whole := measure(sum(rows))
		at, _ := time.ParseInLocation(time.DateOnly, day, time.Local)
		bar := fit(line{say(quiet, at.Format("Jan _2"))}, 8)
		filled := cells(whole, most, room)
		drawn, part := 0, 0.0
		for _, name := range names {
			for _, row := range rows {
				if row.Model == name {
					part += measure(row.Total)
				}
			}
			end := 0
			if whole > 0 {
				end = int(part/whole*float64(filled) + 0.5)
			}
			bar = append(bar, say(colorOf(names, name), strings.Repeat("▆", max(end-drawn, 0))))
			drawn = max(drawn, end)
		}
		t.add(append(bar, say(choose(whole > 0, plain, quiet), choose(filled > 0, " ", "")+choose(whole > 0, show(whole), "–"))))
	}
	return t.lines
}

// cells says how long a bar is. Something is never nothing.
func cells(part, whole float64, room int) int {
	if part <= 0 || whole <= 0 {
		return 0
	}
	return max(int(part/whole*float64(room)+0.5), 1)
}

// shares compares models, or kinds of work.
func (m *model) shares(usage []dashboard.Usage, key func(dashboard.Usage) string, measure func(journal.Total) float64, names []string, colored bool, width int) []line {
	type share struct {
		name  string
		works int
		total journal.Total
	}
	var found []share
	for _, row := range usage {
		index := slices.IndexFunc(found, func(s share) bool { return s.name == key(row) })
		if index < 0 {
			index = len(found)
			found = append(found, share{name: key(row)})
		}
		one := &found[index]
		one.works += row.Works
		one.total.Add(row.Total)
	}
	slices.SortStableFunc(found, func(a, b share) int { return cmp.Compare(measure(b.total), measure(a.total)) })
	var lines []line
	for _, one := range found {
		name, sign := kindName(one.name), say(quiet, "● ")
		if colored {
			name, sign = modelName(one.name), say(colorOf(names, one.name), "■ ")
		}
		lines = append(lines, append(fit(line{sign, say(plain, name)}, min(28, width/2)),
			say(plain, fmt.Sprintf(" %10s", paid(one.total))), say(quiet, fmt.Sprintf(" %8s tokens  %s", compact(tokens(one.total)), report.Count(one.works, "job")))))
	}
	return lines
}
