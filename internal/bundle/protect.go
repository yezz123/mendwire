package bundle

import (
	"path"
	"strings"

	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/glob"
)

// protected lists files that an update never needs to change, and that could
// give it control over CI, git or later agent runs. They are in lower case, the
// way glob.FoldCase writes a name.
var protected = append([]string{
	".git", ".github/**", ".gitlab-ci.yml", ".circleci/**", "**/.gitattributes", "**/.gitmodules", ".husky/**",
	"**/.agents/**", "**/.claude/**", "**/.codex/**", "**/.cursor/**", "**/.gemini/**", "**/.opencode/**", "**/.mcp.json", "**/.cursorrules",
	"**/agents.md", "**/claude.md", "**/gemini.md", "**/skill.md", "**/codeowners",
}, config.FileNames...)

// Protected returns the files a proposed change must not touch.
func Protected(files []string) []string {
	var found []string
	for _, file := range files {
		clean := path.Clean(file)
		if clean != file || strings.HasPrefix(clean, "../") || path.IsAbs(clean) || glob.MatchAny(protected, glob.FoldCase(clean)) {
			found = append(found, file)
		}
	}
	return found
}
