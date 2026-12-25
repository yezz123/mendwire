package internal_test

import (
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"

	"github.com/goccy/go-yaml"
)

var (
	skillRow   = regexp.MustCompile(`\| \[([\w-]+)\]\(\.agents/skills/([\w-]+)/SKILL\.md\) \|`)
	skillName  = regexp.MustCompile("(?:[Ss]ee the ([\\w-]+) skill|skill `([\\w-]+)`)")
	pageLink   = regexp.MustCompile(`\]\(([^)#:]+)(?:#[^)]*)?\)`)
	repoPath   = regexp.MustCompile("`((?:\\.agents|\\.claude|dashboard|docs|examples|internal|skills|team)/[\\w./-]+)`")
	makeTarget = regexp.MustCompile("(?m)(?:^|`)make ([a-z][a-z -]*)")
	testInFile = regexp.MustCompile("`((?:Test|Fuzz)\\w+)` in `([\\w./]+)`")
)

// Agents do what these pages say without a second look, so a file, a command or
// a skill that is gone must not stay in them.
func TestGuidesNameOnlyWhatExists(t *testing.T) {
	t.Parallel()
	skills, err := filepath.Glob("../.agents/skills/*/SKILL.md")
	if err != nil || len(skills) == 0 {
		t.Fatalf("skills = %v, %v", skills, err)
	}
	makefile := read(t, "../Makefile")
	pages := []string{"../AGENTS.md", "../ACCESSIBILITY.md", "../CODE_OF_CONDUCT.md", "../CONTRIBUTING.md", "../.coderabbit.yaml"}
	for _, page := range append(pages, skills...) {
		text := read(t, page)
		for _, link := range pageLink.FindAllStringSubmatch(text, -1) {
			exists(t, page, filepath.Join(filepath.Dir(page), link[1]))
		}
		for _, name := range repoPath.FindAllStringSubmatch(text, -1) {
			exists(t, page, filepath.Join("..", name[1]))
		}
		for _, name := range skillName.FindAllStringSubmatch(text, -1) {
			exists(t, page, filepath.Join("../.agents/skills", name[1]+name[2]))
		}
		for _, targets := range makeTarget.FindAllStringSubmatch(text, -1) {
			for target := range strings.FieldsSeq(targets[1]) {
				if !strings.Contains(makefile, "\n"+target+":") {
					t.Errorf("%s names make %s, which does not exist", page, target)
				}
			}
		}
		for _, test := range testInFile.FindAllStringSubmatch(text, -1) {
			if !strings.Contains(read(t, filepath.Join("..", test[2])), "func "+test[1]+"(") {
				t.Errorf("%s names %s, which is not in %s", page, test[1], test[2])
			}
		}
	}
}

// An agent finds a skill by its description, in AGENTS.md or through the link.
func TestEverySkillCanBeFound(t *testing.T) {
	t.Parallel()
	listed := map[string]bool{}
	for _, row := range skillRow.FindAllStringSubmatch(read(t, "../AGENTS.md"), -1) {
		if row[1] != row[2] {
			t.Errorf("AGENTS.md calls the skill %s %s", row[2], row[1])
		}
		listed[row[2]] = true
	}
	folders, err := os.ReadDir("../.agents/skills")
	if err != nil {
		t.Fatal(err)
	}
	for _, folder := range folders {
		name := folder.Name()
		if !listed[name] {
			t.Errorf("AGENTS.md does not list the skill %s", name)
		}
		header, _, _ := strings.Cut(strings.TrimPrefix(read(t, "../.agents/skills/"+name+"/SKILL.md"), "---\n"), "\n---\n")
		var fields struct{ Name, Description string }
		if err := yaml.UnmarshalWithOptions([]byte(header), &fields, yaml.Strict()); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if fields.Name != name || len(fields.Description) > 1024 || !strings.Contains(fields.Description, "Use when") {
			t.Errorf("%s: name %q, description %q", name, fields.Name, fields.Description)
		}
		if runtime.GOOS == "windows" {
			continue // Git makes a link there only when the person allows it
		}
		if target, err := os.Readlink("../.claude/skills/" + name); err != nil || target != "../../.agents/skills/"+name {
			t.Errorf(".claude/skills/%s leads to %q: %v", name, target, err)
		}
	}
}

func exists(t *testing.T, page, name string) {
	t.Helper()
	if _, err := os.Stat(name); err != nil {
		t.Errorf("%s names %s, which does not exist", page, name)
	}
}

func read(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}
