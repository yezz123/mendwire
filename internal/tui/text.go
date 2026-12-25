package tui

import (
	"cmp"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/charmbracelet/x/ansi"

	"github.com/yezz123/mendwire/internal/journal"
	"github.com/yezz123/mendwire/internal/report"
	"github.com/yezz123/mendwire/internal/steer"
)

// span is a piece of text with one look. Only say makes one, so that nothing
// from outside reaches the terminal as a command.
type span struct {
	text  string
	tone  tone
	under tone // behind the text, only for the logo
	bold  bool
	lit   bool // on the row that is chosen
}

type line []span

func say(t tone, text string) span { return span{text: clean(text), tone: t} }

func loud(t tone, text string) span { return span{text: clean(text), tone: t, bold: true} }

// one makes a line of a single span.
func one(t tone, text string) line { return line{say(t, text)} }

var spaces = strings.NewReplacer("\n", " ", "\t", "    ", "\ufe0f", "") // the last one turns a sign into a picture of another width

func clean(text string) string { return spaces.Replace(report.Printable(text)) }

func (l line) width() int {
	sum := 0
	for _, part := range l {
		sum += ansi.StringWidth(part.text)
	}
	return sum
}

func (l line) String() string {
	var text strings.Builder
	for _, part := range l {
		text.WriteString(part.text)
	}
	return text.String()
}

// fit cuts or fills a line, so that it is exactly this wide.
func fit(l line, width int) line {
	fitted := make(line, 0, len(l)+1)
	left := max(width, 0)
	for _, part := range l {
		wide := ansi.StringWidth(part.text)
		if wide > left {
			part.text = ansi.Truncate(part.text, left, "…")
			wide = ansi.StringWidth(part.text)
			if wide > left { // not even the dots have room
				part.text, wide = "", 0
			}
			fitted, left = append(fitted, part), left-wide
			break
		}
		fitted, left = append(fitted, part), left-wide
	}
	if left > 0 {
		fitted = append(fitted, span{text: strings.Repeat(" ", left)})
	}
	return fitted
}

// right puts a line at the end of the room it has.
func right(l line, width int) line {
	if free := width - l.width(); free > 0 {
		return append(line{{text: strings.Repeat(" ", free)}}, l...)
	}
	return fit(l, width)
}

// ends puts one line at the start and one at the end. The one at the end goes
// first when there is too little room.
func ends(start, end line, width int) line {
	if room := width - start.width() - 1; room >= end.width() {
		return append(fit(start, width-end.width()), end...)
	}
	return fit(start, width)
}

// cut returns the part of a line between two columns.
func cut(l line, from, to int) line {
	var found line
	at := 0
	for _, part := range l {
		wide := ansi.StringWidth(part.text)
		if at < to && at+wide > from {
			part.text = ansi.Cut(part.text, max(from-at, 0), min(to-at, wide))
			found = append(found, part)
		}
		at += wide
	}
	return fit(found, to-from)
}

// wrap breaks a text into lines. It keeps the breaks that are there already.
func wrap(t tone, text string, width int) []line {
	var lines []line
	for part := range strings.SplitSeq(report.Printable(text), "\n") {
		for row := range strings.SplitSeq(ansi.Wrap(clean(part), max(width, 1), " "), "\n") {
			lines = append(lines, line{{text: row, tone: t}})
		}
	}
	return lines
}

// beside puts blocks next to each other. All lines of a block are as wide as its
// first one.
func beside(gap int, blocks ...[]line) []line {
	height := 0
	for _, block := range blocks {
		height = max(height, len(block))
	}
	lines := make([]line, height)
	for i, block := range blocks {
		width := 0
		if len(block) > 0 {
			width = block[0].width()
		}
		for row := range lines {
			var part line
			if row < len(block) {
				part = block[row]
			}
			if i > 0 {
				lines[row] = append(lines[row], span{text: strings.Repeat(" ", gap)})
			}
			lines[row] = append(lines[row], fit(part, width)...)
		}
	}
	return lines
}

// box draws a frame with a title around lines. Without a height, it is as high as
// they are.
func box(edge tone, title line, body []line, width, height int) []line {
	if height == 0 {
		height = len(body) + 2
	}
	inside := max(width-4, 0)
	name := fit(title, min(title.width(), max(width-5, 0)))
	top := append(line{{text: "╭─ ", tone: edge}}, name...)
	top = append(top, span{text: " " + strings.Repeat("─", max(width-name.width()-5, 0)) + "╮", tone: edge})
	lines := []line{fit(top, width)}
	for row := range max(height-2, 0) {
		var content line
		if row < len(body) {
			content = body[row]
		}
		middle := append(line{{text: "│ ", tone: edge}}, fit(content, inside)...)
		lines = append(lines, append(middle, span{text: " │", tone: edge}))
	}
	return append(lines, line{{text: "╰" + strings.Repeat("─", max(width-2, 0)) + "╯", tone: edge}})
}

// money shows small amounts as well, which must not look like nothing.
func money(dollars float64) string {
	if dollars > 0 && dollars < 0.01 {
		return fmt.Sprintf("$%.4f", dollars)
	}
	return "$" + commas(fmt.Sprintf("%.2f", dollars))
}

// paid is like money, and says when nobody knows the price of a model.
func paid(total journal.Total) string {
	switch {
	case !total.Unknown:
		return money(total.CostUSD)
	case total.CostUSD > 0:
		return money(total.CostUSD) + "+"
	}
	return "unknown"
}

func commas(number string) string {
	whole, rest, _ := strings.Cut(number, ".")
	for at := len(whole) - 3; at > 0; at -= 3 {
		whole = whole[:at] + "," + whole[at:]
	}
	if rest == "" {
		return whole
	}
	return whole + "." + rest
}

// compact shortens large numbers.
func compact(number int) string {
	switch {
	case number < 10_000:
		return commas(strconv.Itoa(number))
	case number < 999_500:
		return trim(float64(number)/1e3) + "K"
	case number < 999_500_000:
		return trim(float64(number)/1e6) + "M"
	default:
		return trim(float64(number)/1e9) + "B"
	}
}

func trim(number float64) string {
	if number >= 100 {
		return fmt.Sprintf("%.0f", number)
	}
	return strings.TrimSuffix(fmt.Sprintf("%.1f", number), ".0")
}

// lasted says how long something took, or takes until now when it has no end.
func lasted(started, ended, now time.Time) string {
	if ended.IsZero() {
		ended = now
	}
	seconds := max(int(ended.Sub(started).Round(time.Second).Seconds()), 0)
	minutes, hours := seconds/60, seconds/3600
	switch {
	case seconds < 60:
		return fmt.Sprintf("%d s", seconds)
	case minutes < 10 && seconds%60 > 0:
		return fmt.Sprintf("%d min %d s", minutes, seconds%60)
	case minutes < 60:
		return fmt.Sprintf("%d min", minutes)
	case hours < 48 && minutes%60 > 0:
		return fmt.Sprintf("%d h %d min", hours, minutes%60)
	case hours < 48:
		return fmt.Sprintf("%d h", hours)
	}
	return report.Count(hours/24, "day")
}

func ago(at, now time.Time) string {
	passed := now.Sub(at)
	switch {
	case at.IsZero():
		return ""
	case passed < 45*time.Second:
		return "just now"
	case passed < 59*time.Minute+30*time.Second:
		return fmt.Sprintf("%d min ago", int(passed.Round(time.Minute).Minutes()))
	case passed < 24*time.Hour:
		return fmt.Sprintf("%d h ago", int(passed.Round(time.Hour).Hours()))
	}
	days := int(passed.Round(24*time.Hour).Hours()) / 24
	return fmt.Sprintf("%d %s ago", days, choose(days == 1, "day", "days"))
}

// modelName is the last part of a long name such as "anthropic/claude-x".
func modelName(model string) string {
	return cmp.Or(model[strings.LastIndexByte(model, '/')+1:], "unknown model")
}

func kindName(kind string) string {
	switch kind {
	case "triage-vulnerability", string(steer.Question):
		return "Triage"
	case "second-look", "doubt-code", "doubt-access":
		return "Second look"
	case "judge-code":
		return "Code"
	case "plan-run":
		return "Plan"
	case "repair-update":
		return "Repair"
	case "write-workaround":
		return "Workaround"
	case "answer-review":
		return "Review"
	case "show-mistake":
		return "Test for a mistake"
	case "repair-code":
		return "Repair of code"
	case "list-entries":
		return "List of places"
	case "check-access":
		return "Access checks"
	}
	return kind
}

func sentence(text string) string {
	if text == "" {
		return ""
	}
	return strings.ToUpper(text[:1]) + text[1:]
}
