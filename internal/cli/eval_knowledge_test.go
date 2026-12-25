package cli

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/gittest"
	"github.com/yezz123/mendwire/internal/grade"
	"github.com/yezz123/mendwire/internal/journal"
)

func TestEvalQuestionsFreezesWhatPeopleKnow(t *testing.T) {
	t.Parallel()
	configPath := regionConfig(t)
	writeFiles(t, filepath.Dir(configPath), map[string]string{
		"north.json": `{"made": "2026-12-24", "services": [
			{"id": "api-door", "repository": "acme/api", "environment": "production", "public": true},
			{"id": "web-public", "repository": "Acme/Web", "path": "site/", "environment": "production", "public": true, "proof": "ingress.yaml:12"}]}`,
	})
	dir, _ := gitProject(t, map[string]string{"package-lock.json": lockfile("1.0.0"), "index.js": "require('left-pad')('x', 3)\n"})
	questions := func(args ...string) grade.File {
		t.Helper()
		output := filepath.Join(t.TempDir(), "web.json")
		newApp(t).do(ExitOK, append([]string{"eval", "questions", dir, "--output", output, "--config", configPath}, args...)...)
		root, err := os.OpenRoot(filepath.Dir(output))
		if err != nil {
			t.Fatal(err)
		}
		defer root.Close()
		file, err := grade.Load(root, filepath.Base(output))
		if err != nil {
			t.Fatal(err)
		}
		if len(args) == 0 && strings.Contains(read(t, output), "region_notes") {
			t.Error("the file has texts about regions, and nobody named a repository")
		}
		return file
	}

	yes := true
	want := []grade.RegionNotes{
		{Name: "north", Text: "The shop is open to all visitors.", Deployments: []config.Service{{ID: "web-public", Path: "site/", Environment: "production", Public: &yes, Proof: "ingress.yaml:12"}}},
		{Name: "south", Text: "Only our own staff can open the shop here."},
	}
	if file := questions("--repository", "acme/web"); file.Organization != "Every service is behind a login." || !reflect.DeepEqual(file.RegionNotes, want) {
		t.Errorf("organization %q, regions %+v, want %+v", file.Organization, file.RegionNotes, want)
	}
	// Any other folder may not belong to the organization, as for `mendwire triage`.
	if file := questions(); file.Organization != "" || file.RegionNotes != nil {
		t.Errorf("without a repository: organization %q, regions %+v", file.Organization, file.RegionNotes)
	}
}

// A letter that is no UTF-8 becomes three bytes in the answer file. A text that the
// configuration takes must not be too long there.
func TestEvalQuestionsWritesAFileThatLoadsWithTheLongestTexts(t *testing.T) {
	t.Parallel()
	configPath := regionConfig(t)
	beside := filepath.Dir(configPath)
	writeFiles(t, beside, map[string]string{
		"organization.md": strings.Repeat("\xe9", 8000), "north.md": strings.Repeat("\xe9", 8000), "web.md": strings.Repeat("\xe9", 4000),
	})
	writeFiles(t, beside, map[string]string{filepath.Base(configPath): strings.Replace(regionSettings, "name: acme/web\n", "name: acme/web\n    notes: web.md\n", 1)})
	dir, _ := gitProject(t, map[string]string{"package-lock.json": lockfile("1.0.0"), "index.js": "require('left-pad')('x', 3)\n"})
	output := filepath.Join(t.TempDir(), "web.json")
	newApp(t).do(ExitOK, "eval", "questions", dir, "--output", output, "--config", configPath, "--repository", "acme/web")
	root, err := os.OpenRoot(filepath.Dir(output))
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	file, err := grade.Load(root, "web.json")
	if err != nil {
		t.Fatal(err)
	}
	if len(file.Notes) != 12000 || len(file.Organization) != 24000 || len(file.RegionNotes[0].Text) != 24000 {
		t.Errorf("the texts have %d, %d and %d bytes", len(file.Notes), len(file.Organization), len(file.RegionNotes[0].Text))
	}
}

// The dashboard shows the journal, and people who tune an agent look at it. So the
// answer file stays out of there, and what the agent was asked and looked at.
func TestTheJournalOfAnEvalHasNothingOfTheAnswerFile(t *testing.T) {
	t.Parallel()
	configPath, hosting := evalCentral(t)
	dir := filepath.Join(hosting, "acme", "one.git")
	gittest.Write(t, dir, "door.py", "open_the_door()\n")
	gittest.Git(t, dir, "add", ".")
	gittest.Git(t, dir, "commit", "-q", "-m", "a door")
	answers := filepath.Join(filepath.Dir(configPath), "answers", "one.json")
	var file grade.File
	if err := json.Unmarshal([]byte(read(t, answers)), &file); err != nil {
		t.Fatal(err)
	}
	file.Commit, file.Notes, file.Organization = gittest.Git(t, dir, "rev-parse", "HEAD"), "Frozen notes.", "Every service is behind a login."
	file.RegionNotes = []grade.RegionNotes{
		{Name: "north", Text: "The shop is open to all visitors."},
		{Name: "south", Deployments: []config.Service{{ID: "south-door", Environment: "production"}}},
	}
	file.Questions[0].Regions = []grade.Region{{Region: "north", Exposure: grade.ExposureReachable, Evidence: "Seen in the ingress."}}
	data, err := json.Marshal(file)
	if err != nil {
		t.Fatal(err)
	}
	gittest.Write(t, filepath.Dir(answers), "one.json", string(data))
	address, sent := readsTheDoor(t)
	change(t, configPath, "http://127.0.0.1:1", address)
	change(t, configPath, "arms: [always-not-sure]", "arms: [single, single-knowledge, single-false-region]")
	change(t, configPath, "  - {name: acme/two, answers: answers/two.json}\n", "")
	app := newApp(t)
	app.Journal, app.Endpoints = t.TempDir(), Endpoints{Clone: hosting}
	app.do(ExitOK, "eval", "--config", configPath, "--output", filepath.Join(t.TempDir(), "out"))

	run := journals(t, app)[0]
	if works := run.Works; len(works) != 3 || works[0].Repository != "acme/one" || works[0].Agents[0].Tools == 0 || run.Total.Turns != 6 || run.Total.CostUSD < 0.059 {
		t.Fatalf("the journal has %+v, want the three calls with their costs", run)
	}
	names, err := os.ReadDir(app.Journal)
	if err != nil || len(names) != 1 {
		t.Fatalf("%d journals: %v", len(names), err)
	}
	written := read(t, filepath.Join(app.Journal, names[0].Name()))
	frozen := []string{"Frozen notes.", "behind a login", "open to all visitors", "south-door", "not deployed in this region"}
	contains(t, sent(), frozen...)
	for _, absent := range append(frozen, "could not tell", "Seen in the ingress", "reachable", "Nothing in the project shows it", "alpha-lib", "ADV-one", "door.py") {
		if strings.Contains(written, absent) {
			t.Errorf("the journal has %q:\n%s", absent, written)
		}
	}
}

// The error of a provider can repeat the request, which names the question.
func TestTheJournalOfAnEvalDoesNotRepeatAProviderThatRefuses(t *testing.T) {
	t.Parallel()
	configPath, hosting := evalCentral(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, `{"error":{"message":"cannot read the question about alpha-lib"}}`, http.StatusBadRequest)
	}))
	t.Cleanup(server.Close)
	change(t, configPath, "http://127.0.0.1:1", server.URL)
	change(t, configPath, "arms: [always-not-sure]", "arms: [single]")
	app := newApp(t)
	app.Journal, app.Endpoints = t.TempDir(), Endpoints{Clone: hosting}
	contains(t, app.do(ExitOK, "eval", "--config", configPath, "--output", filepath.Join(t.TempDir(), "out")), "cannot read the question about") // the terminal says it

	run := journals(t, app)[0]
	if len(run.Works) == 0 || run.Works[0].State != journal.Failed || len(run.Logs) == 0 {
		t.Fatalf("the journal has %+v, want a call that failed and a message about it", run)
	}
	if written := read(t, filepath.Join(app.Journal, run.ID+".jsonl")); strings.Contains(written, "alpha-lib") {
		t.Errorf("the journal names the package:\n%s", written)
	}
}
