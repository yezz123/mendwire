package internal_test

import (
	"encoding/json"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/goccy/go-yaml"
)

// scripts is where the website sends people who ask it for an install script.
const scripts = "https://raw.githubusercontent.com/yezz123/mendwire/main/"

// site is the part of docs/docs.json that the tests look at.
type site struct {
	Navigation struct {
		Groups []struct {
			Pages []string
		}
	}
	Redirects []struct {
		Source, Destination string
	}
}

func readSite(t *testing.T) site {
	t.Helper()
	var s site
	if err := json.Unmarshal([]byte(read(t, "../docs/docs.json")), &s); err != nil {
		t.Fatal(err)
	}
	return s
}

// onlyOnGitHub lists the pages that the website leaves out.
func onlyOnGitHub(t *testing.T) []string {
	t.Helper()
	var names []string
	for line := range strings.Lines(read(t, "../docs/.mintignore")) {
		if name := strings.TrimSpace(line); name != "" && !strings.HasPrefix(name, "#") {
			names = append(names, name)
		}
	}
	return names
}

func TestTheWebsiteHasEveryPage(t *testing.T) {
	t.Parallel()
	var listed []string
	for _, group := range readSite(t).Navigation.Groups {
		listed = append(listed, group.Pages...)
	}
	var written []string
	for _, name := range docs(t) {
		if !slices.Contains(onlyOnGitHub(t), name) {
			written = append(written, strings.TrimSuffix(name, path.Ext(name)))
		}
	}
	for _, name := range written {
		if !slices.Contains(listed, name) {
			t.Errorf("docs/docs.json does not list the page %s", name)
		}
	}
	for i, name := range listed {
		if !slices.Contains(written, name) {
			t.Errorf("docs/docs.json lists %s, which is no page of the website", name)
		}
		if slices.Contains(listed[:i], name) {
			t.Errorf("docs/docs.json lists %s twice", name)
		}
	}
}

func TestTheWebsiteForwardsToTheInstallScripts(t *testing.T) {
	t.Parallel()
	want := []string{"/install.ps1", "/install.sh"}
	var got []string
	for _, redirect := range readSite(t).Redirects {
		name, ours := strings.CutPrefix(redirect.Destination, scripts)
		if !ours || redirect.Source != "/"+name {
			t.Errorf("%s leads to %s", redirect.Source, redirect.Destination)
			continue
		}
		read(t, "../"+name)
		got = append(got, redirect.Source)
	}
	if slices.Sort(got); !slices.Equal(got, want) {
		t.Errorf("the website forwards %v, want %v", got, want)
	}
}

// docs lists the pages in the folder docs, without those in folders below it.
func docs(t *testing.T) []string {
	t.Helper()
	var names []string
	for _, pattern := range []string{"*.md", "*.mdx"} {
		found, err := fs.Glob(os.DirFS("../docs"), pattern)
		if err != nil {
			t.Fatal(err)
		}
		names = append(names, found...)
	}
	return names
}

var (
	fence   = regexp.MustCompile("(?ms)^ *```.*?^ *```$")
	code    = regexp.MustCompile("`[^`\n]+`")
	tag     = regexp.MustCompile(`</?([A-Za-z]+)(?: [a-z]+=(?:"[^"]*"|\{\d+\}))*( ?/)?>`)
	icon    = regexp.MustCompile(`icon="([^"]*)"`)
	iconOK  = regexp.MustCompile(`^[a-z]+(-[a-z0-9]+)*$`)
	link    = regexp.MustCompile(`\]\(([^)\s]+)\)|(?:href|src|srcset)="([^"]+)"`)
	heading = regexp.MustCompile(`(?m)^#{1,6} +(.+)$`)
	unslug  = regexp.MustCompile(`[^\p{L}\p{N} _-]`)
)

var onGitHub = []string{"Icon", "Note", "Tip"}

// The website reads every page as MDX, where a stray "<" or "{" breaks it.
// GitHub shows the same files. It leaves out the tags in onGitHub, and keeps the
// text between them.
func TestThePagesWorkOnTheWebsite(t *testing.T) {
	t.Parallel()
	for _, name := range docs(t) {
		if slices.Contains(onlyOnGitHub(t), name) {
			continue
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			head, body, ok := strings.Cut(strings.TrimPrefix(read(t, "../docs/"+name), "---\n"), "\n---\n")
			if !ok {
				t.Fatal("it does not begin with a title, a description and an icon")
			}
			var about struct{ Title, Description, Icon string }
			if err := yaml.Unmarshal([]byte(head), &about); err != nil {
				t.Fatal(err)
			}
			if about.Title == "" || about.Description == "" || !iconOK.MatchString(about.Icon) {
				t.Errorf("it needs a title, a description and an icon, and has %+v", about)
			}
			text := prose(body)
			var open []string // the tags that no other tag has closed yet
			for _, match := range tag.FindAllStringSubmatch(text, -1) {
				if path.Ext(name) == ".md" && (!slices.Contains(onGitHub, match[1]) || match[1] == "Icon" && match[2] == "") {
					t.Errorf("GitHub cannot show %s", match[0])
				}
				switch last := len(open) - 1; {
				case match[2] != "": // it closes itself
				case !strings.HasPrefix(match[0], "</"):
					open = append(open, match[1])
				case last >= 0 && open[last] == match[1]:
					open = open[:last]
				default:
					t.Errorf("%s closes nothing", match[0])
				}
			}
			if len(open) > 0 {
				t.Errorf("nothing closes %v", open)
			}
			for _, match := range icon.FindAllStringSubmatch(text, -1) {
				if !iconOK.MatchString(match[1]) {
					t.Errorf("%q is no name of an icon", match[1])
				}
			}
			for line := range strings.Lines(tag.ReplaceAllString(text, "")) {
				if strings.ContainsAny(line, "<{}") {
					t.Errorf("the website cannot read this line outside of code: %s", line)
				}
				if strings.HasPrefix(line, "> [!") {
					t.Errorf("the website shows this as it is, so use <Note> or <Tip>: %s", line)
				}
				if strings.Contains(line, `| "`) || strings.HasPrefix(line, "#") && strings.ContainsAny(line, `"'`) {
					t.Errorf("the website can turn this quote the wrong way: %s", line)
				}
				if strings.HasPrefix(line, "# ") {
					t.Errorf("the title is shown already: %s", line)
				}
			}
			for _, target := range links(text) {
				file, _, _ := strings.Cut(target, "#")
				switch {
				case strings.Contains(target, "://"), strings.HasPrefix(target, "#"):
				case path.Ext(name) == ".mdx" && strings.HasPrefix(target, "/"):
				case !strings.HasPrefix(target, "./"):
					t.Errorf("a link on the website starts with ./, unlike %s", target)
				case slices.Contains(onlyOnGitHub(t), path.Clean(file)):
					t.Errorf("%s is not on the website", target)
				}
			}
		})
	}
}

// Links that lead nowhere are easy to make when a page or a heading changes.
func TestTheLinksInTheDocsWork(t *testing.T) {
	t.Parallel()
	pages := []string{"README.md", "CONTRIBUTING.md", "SECURITY.md", "ACCESSIBILITY.md", "AGENTS.md", "team/README.md"}
	skills, err := fs.Glob(os.DirFS(".."), ".agents/skills/*/SKILL.md")
	if err != nil {
		t.Fatal(err)
	}
	pages = append(pages, skills...)
	for _, name := range docs(t) {
		pages = append(pages, "docs/"+name)
	}
	for _, name := range pages {
		for _, target := range links(prose(read(t, "../"+name))) {
			if strings.Contains(target, "://") || strings.HasPrefix(target, "mailto:") {
				continue
			}
			file, anchor, _ := strings.Cut(target, "#")
			switch {
			case file == "":
				file = name
			case strings.HasPrefix(file, "/"): // a page of the website
				file = "docs" + file + ".md"
				if _, err := os.Stat(filepath.Join("..", file)); err != nil {
					file += "x"
				}
			default:
				file = path.Join(path.Dir(name), file)
			}
			if _, err := os.Stat(filepath.Join("..", filepath.FromSlash(file))); err != nil {
				t.Errorf("%s: %s leads nowhere", name, target)
				continue
			}
			if anchor != "" && !slices.Contains(anchors(read(t, "../"+file)), anchor) {
				t.Errorf("%s: %s names a heading that does not exist", name, target)
			}
		}
	}
}

// prose leaves out what stands in code.
func prose(text string) string {
	return code.ReplaceAllString(fence.ReplaceAllString(text, ""), "code")
}

func links(text string) []string {
	var targets []string
	for _, match := range link.FindAllStringSubmatch(text, -1) {
		targets = append(targets, match[1]+match[2])
	}
	return targets
}

// anchors returns the names of the headings, as GitHub and the website make them.
func anchors(text string) []string {
	var names []string
	for _, match := range heading.FindAllStringSubmatch(fence.ReplaceAllString(text, ""), -1) {
		title := regexp.MustCompile(`\[([^\]]*)\]\([^)]*\)`).ReplaceAllString(match[1], "$1")
		names = append(names, strings.ReplaceAll(unslug.ReplaceAllString(strings.ToLower(strings.TrimSpace(title)), ""), " ", "-"))
	}
	return names
}
