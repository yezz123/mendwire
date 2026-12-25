package report

import (
	"fmt"
	"strings"
	"text/tabwriter"

	"github.com/yezz123/mendwire/internal/aiuse"
)

const aiHeading = "What this project uses AI for"

// maxAIPlaces is how many files a list for people names for each entry.
const maxAIPlaces = 3

// writeAI writes the list for a terminal.
func writeAI(out *strings.Builder, list *aiuse.List) {
	if list == nil {
		return
	}
	if len(list.Uses) == 0 {
		out.WriteString(noAI(list) + "\n\n")
		return
	}
	out.WriteString(aiHeading + "\n")
	table := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	for _, use := range list.Uses {
		fmt.Fprintf(table, "  %s\t%s\t%s\n", use.Kind, Plain(use.Name), Plain(joinNonEmpty(", ", aiPlaces(use, func(place string) string { return place }), aiDetail(use))))
	}
	_ = table.Flush() // writes to memory
	out.WriteString("\n")
}

// writeAITable writes the list as Markdown.
func writeAITable(out *strings.Builder, list *aiuse.List) {
	if list == nil {
		return
	}
	fmt.Fprintf(out, "\n### %s\n\n", aiHeading)
	if len(list.Uses) == 0 {
		out.WriteString(noAI(list) + "\n")
		return
	}
	out.WriteString("| Kind | Name | Where |\n| --- | --- | --- |\n")
	for _, use := range list.Uses[:min(len(list.Uses), maxMarkdownRows)] {
		fmt.Fprintf(out, "| %s | %s | %s |\n", use.Kind, Escape(use.Name), joinNonEmpty(", ", aiPlaces(use, Code), Escape(aiDetail(use))))
	}
	if more := len(list.Uses) - maxMarkdownRows; more > 0 {
		fmt.Fprintf(out, "\nAnd %d more.\n", more)
	}
}

// noAI says how much was searched, because nothing is also the answer for a folder
// without code.
func noAI(list *aiuse.List) string {
	return fmt.Sprintf("Mendwire knows no AI in this project. It searched %s.", Count(list.Read, "file"))
}

func aiDetail(use aiuse.Use) string {
	if use.AnyVersion {
		return use.Detail + ", in any version"
	}
	return use.Detail
}

func aiPlaces(use aiuse.Use, write func(string) string) string {
	var places []string
	for _, place := range use.Places[:min(len(use.Places), maxAIPlaces)] {
		text := place.File
		if place.Line > 0 {
			text = fmt.Sprintf("%s:%d", place.File, place.Line)
		}
		places = append(places, write(text))
	}
	text := strings.Join(places, ", ")
	if more := len(use.Places) - maxAIPlaces; more > 0 {
		text += " and " + Count(more, "more file")
	}
	return text
}
