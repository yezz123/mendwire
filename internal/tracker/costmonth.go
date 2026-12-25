package tracker

import (
	"cmp"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/yezz123/mendwire/internal/llm"
	"github.com/yezz123/mendwire/internal/report"
	"github.com/yezz123/mendwire/internal/spend"
)

const (
	topJobs = 5
	// maxRows is how many repositories, and how many models, have a row of their own.
	maxRows = 30
	// maxCostName is how many characters of a name the record keeps.
	maxCostName = 120
	otherRows   = "all others"
)

// costMonth says where the money of a month went. It knows only the runs that
// have ended.
type costMonth struct {
	Month        string    `json:"month"`
	Repositories []costRow `json:"repositories,omitempty"`
	Kinds        []costRow `json:"kinds,omitempty"`
	Models       []costRow `json:"models,omitempty"`
	// Top holds the most expensive jobs.
	Top     []spend.Job `json:"top,omitempty"`
	Answers costOfWork  `json:"answers"`
	Repairs costOfWork  `json:"repairs"`
	// Lost is work without a result.
	Lost costOfWork `json:"lost"`
}

// costOfWork says what a number of results cost.
type costOfWork struct {
	Count int     `json:"count"`
	USD   float64 `json:"usd"`
}

func (w *costOfWork) add(count int, usd float64) {
	w.Count += count
	w.USD = spend.Round(w.USD + usd)
}

// costRow sums up the jobs with one name.
type costRow struct {
	Name   string    `json:"name"`
	Jobs   int       `json:"jobs"`
	USD    float64   `json:"usd"`
	Tokens llm.Usage `json:"tokens"`
	// Unknown counts the jobs whose cost nobody knows.
	Unknown int `json:"unknown,omitempty"`
}

func (r *costRow) add(more costRow) {
	r.Jobs += more.Jobs
	r.USD = spend.Round(r.USD + more.USD)
	r.Tokens.Add(more.Tokens)
	r.Unknown += more.Unknown
}

// explain adds what a run bought to the month in which it began. It keeps this
// month and the one before.
func (c *costRecord) explain(made spend.Report, at, now time.Time) {
	first := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
	before := monthOf(first.AddDate(0, 0, -1))
	c.Months = slices.DeleteFunc(c.Months, func(one costMonth) bool { return one.Month < before })
	name := monthOf(at)
	if len(made.Jobs) == 0 || name < before {
		return
	}
	i := slices.IndexFunc(c.Months, func(one costMonth) bool { return one.Month == name })
	if i < 0 {
		c.Months = append(c.Months, costMonth{Month: name})
		slices.SortFunc(c.Months, func(a, b costMonth) int { return cmp.Compare(b.Month, a.Month) })
		i = slices.IndexFunc(c.Months, func(one costMonth) bool { return one.Month == name })
	}
	c.Months[i].add(made)
}

func (m *costMonth) add(made spend.Report) {
	last := -1 // where the job is to which the next helpers belong
	for _, job := range made.Jobs {
		row := costRow{Jobs: 1, USD: job.USD, Tokens: job.Tokens}
		if job.Helpers {
			row.Jobs = 0 // it is a part of the job before it
		}
		if job.Unknown {
			row.Unknown = 1
		}
		m.Repositories = addRow(m.Repositories, cmp.Or(job.Repository, "no repository"), row)
		m.Kinds = addRow(m.Kinds, job.Kind, row)
		m.Models = addRow(m.Models, job.Model, row)
		if job.Helpers && last >= 0 {
			whole := &m.Top[last]
			whole.USD, whole.Unknown = spend.Round(whole.USD+job.USD), whole.Unknown || job.Unknown
			whole.Tokens.Add(job.Tokens)
			continue
		}
		job.Subject, job.Model = shortName(job.Subject), shortName(job.Model)
		last, m.Top = len(m.Top), append(m.Top, job)
	}
	slices.SortStableFunc(m.Top, func(a, b spend.Job) int {
		return cmp.Or(cmp.Compare(b.USD, a.USD), cmp.Compare(b.Tokens.Input+b.Tokens.Output, a.Tokens.Input+a.Tokens.Output))
	})
	m.Top = slices.Clone(m.Top[:min(len(m.Top), topJobs)])
	answers, repairs := made.Bought()
	m.Answers.add(made.Answers, answers)
	m.Repairs.add(made.Repairs, repairs)
	m.Lost.add(made.Lost())
}

// addRow counts a job under a name. When there are too many names, the cheapest
// ones share a row at the end.
func addRow(rows []costRow, name string, more costRow) []costRow {
	name = shortName(name)
	i := slices.IndexFunc(rows, func(row costRow) bool { return row.Name == name })
	if i < 0 {
		i = len(rows)
		rows = append(rows, costRow{Name: name})
	}
	rows[i].add(more)
	slices.SortStableFunc(rows, func(a, b costRow) int {
		return cmp.Or(compareBool(a.Name == otherRows, b.Name == otherRows), cmp.Compare(b.USD, a.USD), cmp.Compare(b.Jobs, a.Jobs))
	})
	if len(rows) <= maxRows {
		return rows
	}
	last := len(rows) - 1 // it can be the shared row already
	rows[last-1].add(rows[last])
	rows[last-1].Name = otherRows
	return rows[:last]
}

func compareBool(a, b bool) int {
	switch {
	case a == b:
		return 0
	case b:
		return -1
	}
	return 1
}

func shortName(name string) string { return report.Shorten(name, maxCostName) }

// write shows the month in Markdown.
func (m *costMonth) write(out *strings.Builder) {
	title := m.Month
	if month, err := time.Parse("2006-01", m.Month); err == nil {
		title = month.Format("January 2006")
	}
	fmt.Fprintf(out, "\n### %s\n", title)
	kinds := slices.Clone(m.Kinds)
	for i := range kinds {
		kinds[i].Name = spend.KindName(kinds[i].Name)
	}
	for _, table := range []struct {
		title string
		rows  []costRow
	}{{"Repository", m.Repositories}, {"Job", kinds}, {"Model", m.Models}} {
		fmt.Fprintf(out, "\n| %s | Jobs | Cost | Tokens in | Of these cached | Tokens out |\n| --- | ---: | ---: | ---: | ---: | ---: |\n", table.title)
		for _, row := range table.rows {
			fmt.Fprintf(out, "| %s | %d | %s | %s | %s | %s |\n", report.Code(row.Name), row.Jobs, price(row.USD, row.Unknown > 0),
				thousands(row.Tokens.Input), share(row.Tokens.Cached, row.Tokens.Input), thousands(row.Tokens.Output))
		}
	}
	out.WriteString("\nThe most expensive jobs:\n\n| Job | About | Repository | Model | Cost |\n| --- | --- | --- | --- | ---: |\n")
	for _, job := range m.Top {
		about := ""
		if job.Subject != "" {
			about = report.Code(job.Subject)
		}
		fmt.Fprintf(out, "| %s | %s | %s | %s | %s |\n", spend.KindName(job.Kind), about, report.Code(job.Repository), report.Code(job.Model), price(job.USD, job.Unknown))
	}
	out.WriteString("\n| What the money brought | How many | Cost | Cost of one |\n| --- | ---: | ---: | ---: |\n")
	for _, work := range []struct {
		name string
		costOfWork
	}{{"Answers", m.Answers}, {"Updates with work of the agent", m.Repairs}, {"Work without a result", m.Lost}} {
		one := ""
		if work.Count > 0 {
			one = fmt.Sprintf("$%.2f", work.USD/float64(work.Count))
		}
		fmt.Fprintf(out, "| %s | %d | $%.2f | %s |\n", work.name, work.Count, work.USD, one)
	}
}

// price never shows a cost that nobody knows as zero.
func price(usd float64, unknown bool) string {
	switch {
	case unknown && usd == 0:
		return "unknown"
	case unknown:
		return fmt.Sprintf("more than $%.2f", usd)
	}
	return fmt.Sprintf("$%.2f", usd)
}

func share(part, whole int) string {
	if whole == 0 {
		return ""
	}
	return fmt.Sprintf("%d%%", part*100/whole)
}

// thousands writes a number of tokens for people.
func thousands(tokens int) string {
	switch {
	case tokens >= 10_000_000:
		return fmt.Sprintf("%d million", tokens/1_000_000)
	case tokens >= 10_000:
		return fmt.Sprintf("%d,000", tokens/1000)
	}
	return strconv.Itoa(tokens)
}
