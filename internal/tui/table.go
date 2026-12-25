package tui

import (
	"fmt"
	"slices"
	"strings"

	"github.com/charmbracelet/x/ansi"

	"github.com/yezz123/mendwire/internal/steer"
)

// column is one column of a table.
type column struct {
	name string
	most int // the widest it gets, or 0 for no limit
	// rest marks the column that gets the room that is left.
	rest  bool
	right bool
	// drop says which columns go first when the terminal is narrow. Those with 0
	// always stay.
	drop int
}

// row is one thing in a table.
type row struct {
	id    string // stays the same when new rows come
	name  string // over its details, when the second cell is not the name
	group string // rows with the same one stand under a title
	cells []span
	more  string      // more text that a search finds
	link  string      // a page on GitHub
	job   *steer.Seen // of an agent that the person can steer
	// detail explains the row.
	detail func(width int) []line
}

func (r row) matches(search string) bool {
	parts := []string{r.more, r.group}
	for _, cell := range r.cells {
		parts = append(parts, cell.text)
	}
	text := strings.ToLower(strings.Join(parts, " "))
	for word := range strings.FieldsSeq(strings.ToLower(search)) {
		if !strings.Contains(text, word) {
			return false
		}
	}
	return true
}

// view is where a person is on a page.
type view struct {
	id     string // the row that is chosen, or "" for the first one, also when new ones come
	at     int    // its place, for when it is gone
	top    int    // the first line that shows
	open   bool   // whether the details fill the page
	scroll int    // how far down a page without rows, or the details, are
	search string
}

// choose finds the row that a person has chosen.
func (v *view) choose(rows []row) int {
	if v.id == "" || len(rows) == 0 {
		v.at = 0
		return 0
	}
	if index := slices.IndexFunc(rows, func(r row) bool { return r.id == v.id }); index >= 0 {
		v.at = index
	} else {
		v.at = min(v.at, len(rows)-1)
		v.id = rows[v.at].id
	}
	return v.at
}

// move goes to another row. The first row is a place and not a thing, so that
// the newest one stays chosen.
func (v *view) move(rows []row, by int) {
	if len(rows) == 0 {
		return
	}
	v.at = min(max(v.choose(rows)+by, 0), len(rows)-1)
	v.id = rows[v.at].id
	if v.at == 0 {
		v.id = ""
	}
}

// unique makes sure that no two rows have the same ID.
func unique(rows []row) []row {
	seen := make(map[string]int, len(rows))
	for i := range rows {
		id := rows[i].id
		seen[id]++
		if seen[id] > 1 {
			rows[i].id = fmt.Sprintf("%s\x00%d", id, seen[id])
		}
	}
	return rows
}

const gap = 2 // between two columns

// widths says how wide each column is. One without room gets -1.
func widths(columns []column, rows []row, room int) []int {
	found := make([]int, len(columns))
	for i, column := range columns {
		found[i] = ansi.StringWidth(column.name)
		for _, row := range rows {
			found[i] = max(found[i], ansi.StringWidth(row.cells[i].text))
		}
		if column.most > 0 {
			found[i] = min(found[i], column.most)
		}
	}
	const least = 18 // for the column that gets the rest
	need := func() int {
		sum := -gap
		for i, wide := range found {
			switch {
			case wide < 0:
			case columns[i].rest:
				sum += gap + min(wide, least)
			default:
				sum += gap + wide
			}
		}
		return sum
	}
	for need() > room {
		first := -1
		for i, column := range columns {
			if found[i] >= 0 && column.drop > 0 && (first < 0 || column.drop > columns[first].drop) {
				first = i
			}
		}
		if first < 0 {
			break
		}
		found[first] = -1
	}
	for i, column := range columns {
		if column.rest {
			least := min(found[i], least)
			found[i] = max(found[i], 0)
			found[i] = max(room-need()+least, 0)
		}
	}
	return found
}

// table draws the rows that fit, with the chosen one among them.
func table(columns []column, rows []row, v *view, width, height int) []line {
	at := v.choose(rows)
	wide := widths(columns, rows, width-2)
	draw := func(cell func(int) span, mark span) line {
		drawn := line{mark, {text: " ", lit: mark.lit}}
		for i, column := range columns {
			if wide[i] < 0 {
				continue
			}
			if len(drawn) > 2 {
				drawn = append(drawn, span{text: strings.Repeat(" ", gap), lit: mark.lit})
			}
			part := line{cell(i)}
			if column.right {
				part = right(part, wide[i])
			} else {
				part = fit(part, wide[i])
			}
			for j := range part {
				part[j].lit = mark.lit
			}
			drawn = append(drawn, part...)
		}
		drawn = fit(drawn, width)
		drawn[len(drawn)-1].lit = mark.lit
		return drawn
	}

	// The titles of the groups are lines, too.
	type place struct{ row, title int }
	var places []place
	chosen, last := 0, ""
	for i, row := range rows {
		if row.group != last {
			if len(places) > 0 {
				places = append(places, place{-1, -1})
			}
			places = append(places, place{-1, i})
			last = row.group
		}
		if i == at {
			chosen = len(places)
		}
		places = append(places, place{i, -1})
	}
	room := max(height-1, 1)
	if at == 0 {
		v.top = 0
	}
	first := chosen
	for first > 0 && places[first-1].row < 0 && room > 3 {
		first-- // with the title above it
	}
	v.top = max(min(v.top, first), chosen-room+1)
	v.top = min(v.top, max(len(places)-room, 0))

	head := draw(func(i int) span { return say(quiet, columns[i].name) }, span{text: " "})
	lines := []line{head}
	for _, place := range places[min(v.top, len(places)):min(v.top+room, len(places))] {
		switch {
		case place.title >= 0:
			lines = append(lines, fit(line{{text: "  "}, loud(plain, rows[place.title].group)}, width))
		case place.row < 0:
			lines = append(lines, fit(nil, width))
		default:
			mark := span{text: " "}
			if place.row == at {
				mark = span{text: "▌", tone: brand, lit: true}
			}
			lines = append(lines, draw(func(i int) span {
				cell := rows[place.row].cells[i]
				cell.bold = cell.bold || place.row == at && i == 0
				return cell
			}, mark))
		}
	}
	return lines[:min(len(lines), height)]
}

// text collects the lines of a detail or of a page without rows.
type text struct {
	width int
	lines []line
}

func (t *text) add(lines ...line) { t.lines = append(t.lines, lines...) }

// title starts a part, with a line above it that is empty.
func (t *text) title(words string) {
	if len(t.lines) > 0 {
		t.add(nil)
	}
	t.add(line{loud(plain, words)})
}

func (t *text) say(tone tone, words string) {
	if words != "" {
		t.add(wrap(tone, words, t.width)...)
	}
}

// item is a paragraph after a sign.
func (t *text) item(sign span, tone tone, words string) {
	indent := ansi.StringWidth(sign.text) + 1
	for i, row := range wrap(tone, words, t.width-indent) {
		start := line{{text: strings.Repeat(" ", indent)}}
		if i == 0 {
			start = line{sign, {text: " "}}
		}
		t.add(append(start, row...))
	}
}

// fact is a name with a value. Facts without a value are left out.
func (t *text) fact(name string, value ...span) {
	const room = 14
	if len(value) == 0 || line(value).width() == 0 {
		return
	}
	if whole := line(value); len(value) == 1 && whole.width() > t.width-room {
		for i, row := range wrap(value[0].tone, value[0].text, t.width-room) {
			start := fit(one(quiet, name), room)
			if i > 0 {
				start = fit(nil, room)
			}
			t.add(append(start, row...))
		}
		return
	}
	t.add(append(fit(one(quiet, name), room), value...))
}

// window is the part of the lines that shows. It keeps the place in range.
func window(lines []line, scroll *int, width, height int) []line {
	*scroll = max(min(*scroll, len(lines)-height), 0)
	var shown []line
	for _, line := range lines[*scroll:min(*scroll+height, len(lines))] {
		shown = append(shown, fit(line, width))
	}
	return shown
}
