package report

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/yezz123/mendwire/internal/model"
)

// maxPlaces is how many places of one problem a table lists.
const maxPlaces = 10

// FileURL links to a line of a file on GitHub. Without a line, it links to the
// file.
func FileURL(repository, commit, file string, line int) string {
	parts := strings.Split(file, "/")
	for i, part := range parts {
		parts[i] = strings.NewReplacer("(", "%28", ")", "%29").Replace(url.PathEscape(part))
	}
	address := fmt.Sprintf("https://github.com/%s/blob/%s/%s", repository, commit, strings.Join(parts, "/"))
	if line > 0 {
		address += fmt.Sprintf("#L%d", line)
	}
	return address
}

// Weaknesses writes a table with one row for each rule. The weaknesses have to
// be sorted.
func Weaknesses(repository, commit string, found []model.Weakness) string {
	var out strings.Builder
	out.WriteString("| Severity | Problem | Where |\n| --- | --- | --- |\n")
	for start := 0; start < len(found); {
		first, end := found[start], start
		var places []string
		for ; end < len(found) && found[end].ID() == first.ID() && found[end].Severity == first.Severity; end++ {
			if len(places) < maxPlaces {
				at := found[end]
				name := at.File
				if at.Line > 0 {
					name += fmt.Sprintf(":%d", at.Line)
				}
				in := commit
				if at.Commit != "" {
					in = at.Commit
					name += " in " + at.Commit[:min(len(at.Commit), 7)]
				}
				places = append(places, Link(name, FileURL(repository, in, at.File, at.Line)))
			}
		}
		where := strings.Join(places, ", ")
		if more := end - start - len(places); more > 0 {
			where += fmt.Sprintf(" and %d more", more)
		}
		fmt.Fprintf(&out, "| %s | %s: %s | %s |\n", first.Severity, Link(first.ID(), first.URL), Escape(Shorten(first.Title, 200)), where)
		start = end
	}
	return out.String()
}
