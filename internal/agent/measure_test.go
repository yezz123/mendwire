package agent

import (
	"cmp"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/yezz123/mendwire/internal/codemap"
	"github.com/yezz123/mendwire/internal/execx"
	"github.com/yezz123/mendwire/internal/llm"
)

// TestMeasureTheMap compares how much an agent reads with and without a map of the
// code, to answer the same question about a function: what does it do, and what
// calls it? It asks no model. It needs Graphify and checkouts of real projects, so
// it only runs when a person names their folders:
//
//	MENDWIRE_MEASURE=../cobra:../flask go test -run TestMeasureTheMap -v ./internal/agent
//
// Four agents answer. Each one searches for the name first. Then
//   - "pages" opens every file with a match at the lines before it, as read_file
//     worked before it could end at a line,
//   - "lines" has no map, and reads 40 lines before and 40 after every match,
//   - "map" asks the map for the callers, and reads the function and its callers,
//   - "checked" does that too, and then reads 40 lines before and after every match
//     that the map did not lead to. So it misses nothing that "lines" sees.
//
// All of them leave out files that hold no code, such as a changelog. Real models read less carefully or more, so this shows what the tools can save,
// and not what a model saves.
func TestMeasureTheMap(t *testing.T) {
	folders := os.Getenv("MENDWIRE_MEASURE")
	if folders == "" {
		t.Skip("MENDWIRE_MEASURE names no folders")
	}
	for _, dir := range filepath.SplitList(folders) {
		t.Run(filepath.Base(dir), func(t *testing.T) {
			t.Parallel()
			root, err := os.OpenRoot(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer root.Close()
			m := &measured{t: t, space: &workspace{root: root}, code: map[string]bool{}}
			m.atlas = &atlas{runner: execx.System{}, dir: dir, space: m.space}
			if m.atlas.drawn, err = codemap.Draw(t.Context(), execx.System{}, dir); err != nil {
				t.Fatal(err)
			}
			names := m.functions()
			rand.New(rand.NewPCG(1, 2)).Shuffle(len(names), func(i, j int) { names[i], names[j] = names[j], names[i] })
			var pages, lines, mapped, checked []int
			shown, all := 0, 0
			for _, name := range names[:min(len(names), 60)] {
				a, b, c, d, seen, calls := m.question(name)
				pages, lines, mapped, checked = append(pages, a), append(lines, b), append(mapped, c), append(checked, d)
				shown, all = shown+seen, all+calls
			}
			t.Logf("%d functions; about %d tokens for each with pages, %d with lines, %d with the map, %d with the map checked (medians %d, %d, %d, %d); of %d lines of code with the name, the map led to %d",
				len(pages), mean(pages), mean(lines), mean(mapped), mean(checked), median(pages), median(lines), median(mapped), median(checked), all, shown)
		})
	}
}

type measured struct {
	t     *testing.T
	space *workspace
	atlas *atlas
	code  map[string]bool // the files in the map
}

// tokens is a rough count: four characters for each.
func tokens(texts ...string) int { return len(strings.Join(texts, "")) / 4 }

func mean(values []int) int {
	sum := 0
	for _, value := range values {
		sum += value
	}
	return sum / max(len(values), 1)
}

func median(values []int) int {
	slices.Sort(values)
	return values[len(values)/2]
}

func (m *measured) use(tool string, input any) string {
	arguments, _ := json.Marshal(input)
	call := llm.Call{Name: tool, Arguments: string(arguments)}
	if m.atlas.has(tool) {
		return m.atlas.do(m.t.Context(), call)
	}
	return m.space.do(call)
}

var defined = regexp.MustCompile(`(?m)^([\d]+)(?:-\d+| to the end)?\t(\S+)$`)

// functions lists the names in the map that only one part of the code has, and
// that something calls.
func (m *measured) functions() []string {
	count := map[string]int{}
	for file := range strings.Lines(m.use(listTool, in{})) {
		for _, found := range defined.FindAllStringSubmatch(m.use(outlineTool, in{"path": strings.TrimSpace(file)}), -1) {
			m.code[strings.TrimSpace(file)] = true
			name := found[2][strings.LastIndex(found[2], ".")+1:]
			if regexp.MustCompile(`^\w{4,}$`).MatchString(name) && !regexp.MustCompile(`(?i)^test`).MatchString(name) {
				count[name]++
			}
		}
	}
	var names []string
	for name, times := range count {
		if times == 1 && caller.MatchString(m.use(callersTool, in{"name": name})) {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return names
}

var (
	match  = regexp.MustCompile(`(?m)^([^:\n]+):(\d+): `)
	caller = regexp.MustCompile(`(?m)^  (\S+?):([\d,]+)…? .*?(?:\(lines (\d+)(?:-(\d+)| to the end)?\))?$`)
	itself = regexp.MustCompile(`(?m)^\S+, (\S+) lines (\d+)(?:-(\d+)| to the end)?:$`)
)

// span is a part of a file.
type span struct {
	file     string
	from, to int
}

// question returns the tokens that the four agents read, and how many of the
// lines with the name are in what the third one read.
func (m *measured) question(name string) (pages, lines, mapped, checked, shown, all int) {
	search := m.use(searchTool, in{"text": `\b` + name + `\b`})
	callers := m.use(callersTool, in{"name": name})
	var wide, near, exact []span
	type line struct {
		file string
		at   int
	}
	var matches []line
	for _, found := range match.FindAllStringSubmatch(search, -1) {
		at := number(found[2])
		if !m.code[found[1]] {
			continue
		}
		matches = append(matches, line{found[1], at})
		wide = append(wide, span{found[1], max(at-20, 1), max(at-20, 1) + maxLines - 1})
		near = append(near, span{found[1], max(at-40, 1), at + 40})
	}
	for _, found := range itself.FindAllStringSubmatch(callers, -1) {
		exact = append(exact, span{found[1], number(found[2]), cmp.Or(number(found[3]), number(found[2])+maxLines-1)})
	}
	for _, found := range caller.FindAllStringSubmatch(callers, -1) {
		if found[3] == "" { // outside any function: only the line and those around it
			at := number(strings.Split(found[2], ",")[0])
			exact = append(exact, span{found[1], max(at-5, 1), at + 5})
			continue
		}
		exact = append(exact, span{found[1], number(found[3]), cmp.Or(number(found[4]), number(found[3])+maxLines-1)})
	}
	rest := slices.Clone(exact)
	for i, one := range matches {
		if slices.ContainsFunc(exact, func(s span) bool { return s.file == one.file && s.from <= one.at && one.at <= s.to }) {
			shown++
		} else {
			rest = append(rest, near[i])
		}
	}
	searched, asked := tokens(search), tokens(search, callers)
	return searched + m.read(wide), searched + m.read(near), asked + m.read(exact), asked + m.read(rest), shown, len(matches)
}

func number(text string) int {
	value, _ := strconv.Atoi(text)
	return value
}

// read opens the parts, and leaves out what it has read before.
func (m *measured) read(parts []span) int {
	slices.SortFunc(parts, func(a, b span) int { return cmp.Or(cmp.Compare(a.file, b.file), cmp.Compare(a.from, b.from)) })
	sum, before := 0, span{}
	for _, part := range parts {
		if part.file == before.file {
			if part.to <= before.to {
				continue
			}
			part.from = max(part.from, before.to+1)
		}
		before = part
		text := m.use(readTool, in{"path": part.file, "from": part.from, "to": part.to})
		if strings.HasPrefix(text, failed) && !strings.Contains(text, "has only") {
			m.t.Error(fmt.Sprint(part, text))
		}
		sum += tokens(text)
	}
	return sum
}
