package news

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/scan"
)

func TestAListKeepsWhatARunDidNotSee(t *testing.T) {
	t.Parallel()
	feeds := &world{flaws: []model.Advisory{flaw("CVE-1", "pad", model.SeverityHigh)}}
	list := feeds.after(t)
	if shop := list.Repositories["acme/shop"]; len(shop.Components) != 1 || len(shop.Known) != 1 || shop.Known[0].IDs[0] != "CVE-1" || shop.Commit != "c1" || !shop.At.Equal(noon) {
		t.Fatalf("%+v", shop)
	}
	path := filepath.Join(t.TempDir(), "packages.json")
	if err := list.Save(path); err != nil {
		t.Fatal(err)
	}
	if err := list.Save(path); err != nil { // over the old one
		t.Fatal(err)
	}
	loaded, err := Load(path)
	if err != nil || !reflect.DeepEqual(loaded, list) {
		t.Fatalf("%+v, %v, want %+v", loaded, err, list)
	}

	// A run for the blog says nothing about the shop, and a clone that failed says
	// nothing about the blog.
	blog := feeds.ran("acme/blog", "quill")
	blog.Commit = "c2"
	loaded.Update([]bundle.Repository{blog}, projects)
	loaded.Update([]bundle.Repository{{Name: "acme/blog", Error: "could not clone it"}}, projects)
	if !reflect.DeepEqual(loaded.Repositories["acme/shop"], list.Repositories["acme/shop"]) {
		t.Errorf("the shop is now %+v", loaded.Repositories["acme/shop"])
	}
	if got := loaded.Repositories["acme/blog"]; got.Commit != "c2" || got.Components[0].Name != "quill" {
		t.Errorf("the blog is now %+v", got)
	}
	loaded.Update(nil, projects[1:])
	if len(loaded.Repositories) != 1 {
		t.Errorf("nobody looks after the shop any more, but it stays: %+v", loaded)
	}
}

// One package can be in a lockfile many times. Once is enough here.
func TestAListIsShort(t *testing.T) {
	t.Parallel()
	first, second := uses("pad"), uses("pad")
	first.Line, second.Line = 3, 9
	list := none()
	found := scan.Result{ScannedAt: noon, Found: []model.Component{first, second, uses("ink")}}
	found.Findings = []model.Finding{{Component: first, Advisory: flaw("CVE-1", "pad", model.SeverityLow)}, {Component: second, Advisory: flaw("CVE-1", "pad", model.SeverityLow)}}
	list.Update([]bundle.Repository{{Name: "acme/shop", Scan: found}}, projects)
	if shop := list.Repositories["acme/shop"]; len(shop.Components) != 2 || len(shop.Known) != 1 {
		t.Errorf("%+v", shop)
	}
}

func TestLoad(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if list, err := Load(filepath.Join(dir, "missing.json")); err != nil || list.Repositories == nil || len(list.Repositories) != 0 {
		t.Errorf("a missing file: %+v, %v", list, err)
	}
	for text, want := range map[string]string{"": "is damaged, so delete it", `{"repositories":[]}`: "is damaged, so delete it", `{"repositories":{"a":`: "is damaged, so delete it", "null": "", "{}": ""} {
		path := filepath.Join(dir, "list.json")
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		list, err := Load(path)
		if want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) || list.Repositories == nil || len(list.Repositories) != 0 {
			t.Errorf("%q: %+v, %v", text, list, err)
		}
	}
	if _, err := Load(dir); err == nil {
		t.Error("a folder is a list")
	}
}

// The code of a project could change the list. The worst that this can do is one run
// that nobody needed, for a project in the configuration.
func TestAListFromAStranger(t *testing.T) {
	t.Parallel()
	feeds := &world{flaws: []model.Advisory{flaw("CVE-1", "pad", model.SeverityHigh)}}
	list, told := (&world{}).after(t), none()
	list.Repositories["evil/repo"] = list.Repositories["acme/shop"]
	list.Repositories["$(id)"] = list.Repositories["acme/shop"]
	blog := list.Repositories["acme/blog"]
	blog.Commit = "../../../user"
	blog.Components = append(blog.Components, model.Component{Name: "pad"}, model.Component{})
	list.Repositories["acme/blog"] = blog
	if got, _, _ := look(t, feeds.looker(), list, told); got != "Acme/Shop acme/blog" {
		t.Errorf("%q has news", got)
	}
	if got, _, _ := look(t, feeds.looker(), list, told); got != "" {
		t.Errorf("the same again: %q", got)
	}
	shop := list.Repositories["acme/shop"]
	shop.At = noon.AddDate(50, 0, 0)
	list.Repositories["acme/shop"] = shop
	looker := feeds.looker()
	looker.Host = &pushes{head: "c2", files: []string{"go.mod"}, complete: true}
	for i, want := range []string{"Acme/Shop", ""} {
		if got, _, _ := look(t, looker, list, told); strings.Contains(got, "Shop") != (want != "") {
			t.Errorf("look %d after a push: %q", i+1, got)
		}
	}
	if len(told.Repositories) != 2 {
		t.Errorf("a stranger is remembered: %+v", told)
	}
}

func TestProjectsThatNoRunHasSaved(t *testing.T) {
	t.Parallel()
	feeds := &world{}
	looker, list := feeds.looker(), feeds.after(t)
	looker.Config.Repositories = append([]config.Repository{{Name: "acme/new"}}, projects...)
	_, _, found := look(t, looker, list, none())
	if text := found.Markdown(); len(found.Problems) != 0 || !strings.Contains(text, "Not compared, because no run has saved the packages: acme/new.") || !strings.Contains(text, "the packages of 2 projects") {
		t.Errorf("%q\n%s", found.Problems, text)
	}
	// Without any, there is nothing to compare at all.
	if _, _, found := look(t, looker, none(), none()); len(found.Problems) != 1 || strings.Contains(found.Markdown(), "Nothing is new") {
		t.Errorf("%q\n%s", found.Problems, found.Markdown())
	}
}

func TestALongTextAboutNews(t *testing.T) {
	t.Parallel()
	item := Item{Repository: "acme/shop"}
	for range perItem + 2 {
		item.Findings = append(item.Findings, Finding{model.Finding{Component: uses("a|b"), Advisory: model.Advisory{ID: "CVE-1", URL: "https://x.test/1"}}, "attackers use it"})
	}
	news := News{Items: []Item{item}, Problems: make([]string, maxTexts+1), Looked: 1, Oldest: noon}
	for i := range news.Problems {
		news.Problems[i] = "feed: <b>@everyone</b>"
	}
	text := news.Markdown()
	if strings.Count(text, "attackers use it") != perItem || !strings.Contains(text, "<br>and 2 more |") || !strings.Contains(text, "- and 1 more\n") || strings.Contains(text, "<b>") || strings.Contains(text, "@everyone") {
		t.Errorf("the text is\n%s", text)
	}
	if !strings.Contains(text, "The oldest list of packages is from 2026-12-25 12:00 UTC.") || !strings.Contains(text, "To look into it: `mendwire run --repository acme/shop`") {
		t.Errorf("the text is\n%s", text)
	}
}
