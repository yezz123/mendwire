package tui

import (
	"image/color"
	"strings"

	"charm.land/lipgloss/v2"
)

// tone says what a text is, and the theme gives it a color. Every state also has
// a sign and a word, so nobody needs to see the colors.
type tone int

const (
	plain tone = iota
	quiet
	brand // the coral of the logo, for what a person can do
	petal
	overlap
	edge // frames and lines
	good
	busy
	warn
	bad
	chart // the first of the colors for models
	chart2
	chart3
	chart4
	chart5
	chartRest
)

// colors are those of the dashboard, for light and dark terminals.
var colors = map[tone][2]string{
	quiet:     {"#6b625c", "#ada39c"},
	brand:     {"#c23632", "#f97070"},
	petal:     {"#f78b86", "#f97070"},
	overlap:   {"#d8433f", "#ffc6c2"},
	edge:      {"#d9cfc9", "#453c37"},
	good:      {"#14713a", "#5ccb80"},
	busy:      {"#1c63ad", "#7ab5f3"},
	warn:      {"#8a5800", "#e5ae45"},
	bad:       {"#b0261f", "#ff9088"},
	chart:     {"#e0524d", "#ea6260"},
	chart2:    {"#2f7fd1", "#3f8fe0"},
	chart3:    {"#d99a00", "#c98a10"},
	chart4:    {"#7a4fd0", "#9a80ee"},
	chart5:    {"#0f9d7a", "#12a583"},
	chartRest: {"#9b918a", "#857b74"},
}

var chosen = [2]string{"#faf0ed", "#2c2320"} // behind the row that is chosen

// theme turns spans into what a terminal understands. Bubble Tea then takes only
// the colors that this terminal has, and none with NO_COLOR.
type theme struct {
	side   int // 0 for a light terminal, 1 for a dark one
	styles map[span]lipgloss.Style
}

func newTheme(dark bool) theme {
	t := theme{styles: map[span]lipgloss.Style{}}
	if dark {
		t.side = 1
	}
	return t
}

func (t theme) style(part span) lipgloss.Style {
	part.text = ""
	style, known := t.styles[part]
	if !known {
		style = lipgloss.NewStyle().Bold(part.bold)
		if pair, ok := colors[part.tone]; ok {
			style = style.Foreground(t.color(pair))
		}
		if pair, ok := colors[part.under]; ok {
			style = style.Background(t.color(pair))
		}
		if part.lit {
			style = style.Background(t.color(chosen))
		}
		t.styles[part] = style
	}
	return style
}

func (t theme) color(pair [2]string) color.Color { return lipgloss.Color(pair[t.side]) }

func (t theme) paint(lines []line) string {
	var text strings.Builder
	for i, line := range lines {
		if i > 0 {
			text.WriteByte('\n')
		}
		for _, part := range line {
			if part.text != "" {
				text.WriteString(t.style(part).Render(part.text))
			}
		}
	}
	return text.String()
}

// The logo of docs/logo in small: p is a petal, and o is where two overlap. One
// character of the terminal shows two of these in each direction.
var logo = []string{
	"........poop........poop........",
	"......pppoooppp..pppoooppp......",
	"....ppppooooppppppppoooopppp....",
	"...pppppoooopppoopppooooppppp...",
	"..ppppppooooppooooppoooopppppp..",
	".ppppppppoopppoooopppoopppppppp.",
	".ppppppppooppooooooppoopppppppp.",
	".ppppppppppppoooooopppppppppppp.",
	"ppppppppp..ppoooooopp..ppppppppp",
	"pppppppp....oooooooo....pppppppp",
	"ppppppp.....poooooop.....ppppppp",
	"pppppp.......poooop.......pppppp",
	"pppp.........pppppp.........pppp",
	".p............................p.",
}

// quarters has a sign for each set of quarters. The upper left one counts 1, the
// one beside it 2, and those below 4 and 8.
var quarters = []rune(" ▘▝▀▖▌▞▛▗▚▐▜▄▙▟█")

func drawLogo() []line {
	var lines []line
	for row := 0; row < len(logo); row += 2 {
		var drawn line
		for at := 0; at < len(logo[row]); at += 2 {
			petals, overlaps := 0, 0
			for i, part := range logo[row][at:at+2] + logo[row+1][at:at+2] {
				switch part {
				case 'p':
					petals |= 1 << i
				case 'o':
					overlaps |= 1 << i
				}
			}
			cell := span{text: string(quarters[petals|overlaps]), tone: petal}
			switch {
			case overlaps == 0:
			case petals|overlaps == 15 && petals > 0:
				cell = span{text: string(quarters[overlaps]), tone: overlap, under: petal}
			default: // a sign has one color, and what is behind it stays as it is
				cell.tone = overlap
			}
			drawn = append(drawn, cell)
		}
		lines = append(lines, drawn)
	}
	return lines
}

// state is how a word such as "failed" looks.
type state struct {
	sign string
	tone tone
	name string // when the word alone is not clear
}

var states = map[string]state{
	"running":  {"◐", busy, ""},
	"finished": {"✓", good, ""},
	"failed":   {"✗", bad, ""},
	"stopped":  {"■", warn, ""},

	"passed": {"✓", good, ""},
	"none":   {"–", quiet, "no checks"},

	"ready":    {"✓", good, ""},
	"optional": {"○", quiet, ""},
	"missing":  {"?", bad, ""},
	"broken":   {"✗", bad, "does not work"},

	"affected":     {"▲", bad, ""},
	"not affected": {"✓", good, ""},
	"not sure":     {"?", warn, ""},

	"fixed":                {"✓", good, ""},
	"partial":              {"●", warn, ""},
	"temporary workaround": {"●", warn, ""},
	"unsupported":          {"–", warn, ""},
	"waiting":              {"○", quiet, ""},
	"created":              {"✓", good, ""},
	"updated":              {"✓", good, ""},

	"critical": {"▲", bad, ""},
	"high":     {"▲", bad, ""},
	"medium":   {"●", warn, ""},
	"low":      {"·", quiet, ""},

	"info":  {"·", quiet, ""},
	"warn":  {"▲", warn, "warning"},
	"error": {"✗", bad, ""},
}

// badge shows a state with its sign and its word.
func badge(word string) span {
	found, known := states[strings.ToLower(word)]
	if !known {
		found = state{sign: "–", tone: quiet}
	}
	name := found.name
	if name == "" {
		name = word
	}
	return say(found.tone, found.sign+" "+sentence(name))
}

const spinner = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"
