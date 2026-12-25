package scanner

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/yezz123/mendwire/internal/glob"
)

// maxUnread is how many files an error names.
const maxUnread = 5

// unread returns an error that names the files a tool left out. Without it, a
// file with a mistake in it would look as if it was fine. The lines are matches in
// the tool's messages, with the file, which can have quotes, as the first group.
func unread(tool string, lines [][]string, exclude []string) error {
	var files []string
	for _, line := range lines {
		if file := skippedPath(line); !glob.MatchAny(exclude, file) && !slices.Contains(files, file) {
			files = append(files, file)
		}
	}
	if len(files) == 0 {
		return nil
	}
	names := files[:min(len(files), maxUnread)]
	text := strings.Join(names, ", ")
	if more := len(files) - len(names); more > 0 {
		text += fmt.Sprintf(" and %d more", more)
	}
	return fmt.Errorf("%s could not read %s; correct it, or leave it out with exclude_paths", tool, text)
}

// skippedPath returns the file or the folder in such a line. Some names have quotes
// around them there.
func skippedPath(line []string) string {
	name, err := strconv.Unquote(line[1])
	if err != nil {
		name = line[1]
	}
	return inside(name)
}
