package bundle

import (
	"path"
	"strings"

	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/glob"
)

// protected lists files that an update never needs to change, and that reach
// further than the project's own code: into CI, Git, editors, agents, package
// managers and the choice of reviewers. They are in lower case, the way
// glob.FoldCase writes a name.
var protected = append([]string{
	".git", "**/.gitattributes", "**/.gitmodules", ".lfsconfig", "**/codeowners",

	// A CI service runs these for a new branch before anybody has looked at it.
	// Those without "**/" count only at the top: "go mod vendor" copies such
	// files of a module into the vendor folder, where nothing reads them.
	".github/**", ".gitlab-ci.yml", ".gitlab/**", ".gitea/**", ".forgejo/**", ".circleci/**", ".buildkite/**", ".semaphore/**", ".teamcity/**",
	".tekton/**", ".travis.yml", ".cirrus.*", ".drone.*", ".woodpecker*", "appveyor.yml", ".appveyor.yml",
	"azure-pipelines*.yml", "azure-pipelines*.yaml", "azure-pipelines/**", ".azure-pipelines/**",
	"bitbucket-pipelines.yml", "buildspec.yml", "cloudbuild.yaml", "cloudbuild.yml", "cloudbuild.json", "**/jenkinsfile",

	// Git hooks and editors run these for whoever tries out the change.
	"**/.husky/**", ".githooks/**", "lefthook.*", "lefthook-local.*", ".lefthook*", ".config/lefthook*", ".pre-commit-config.yaml",
	"**/.vscode/**", "**/*.code-workspace", "**/.idea/**", "**/.zed/**", "**/devcontainer.json", "**/.devcontainer.json",

	// Agents take orders from these.
	"**/.agents/**", "**/.claude/**", "**/.codex/**", "**/.cursor/**", "**/.gemini/**", "**/.opencode/**", "**/.windsurf/**", "**/.roo/**",
	"**/.kiro/**", "**/.qwen/**", "**/.junie/**", "**/.amazonq/**", "**/.continue/**", "**/.clinerules", "**/.cursorrules", "**/.windsurfrules", "**/.aider*",
	"**/.mcp.json", "**/mcp.json", "**/mcp_config.json", "**/opencode.json*", "**/agents.md", "**/agents.override.md", "**/claude.md", "**/claude.local.md", "**/gemini.md", "**/skill.md",

	// The settings of package managers can name another registry or code to run,
	// and no update writes them. That is why pnpm-workspace.yaml is not here:
	// pnpm keeps versions in it.
	"**/.npmrc", "**/.yarnrc", "**/.yarnrc.yml", "**/.yarn/releases/**", "**/.yarn/plugins/**", "**/.pnpmfile.*js", "**/bunfig.toml",
	"**/uv.toml", "**/pip.conf", "**/poetry.toml", "**/pdm.toml", "**/.cargo/config", "**/.cargo/config.toml", "**/.bundle/config", "auth.json",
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
