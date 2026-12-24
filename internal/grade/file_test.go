package grade

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/triage"
)

const goodCommit = "0123456789abcdef0123456789abcdef01234567"

func goodQuestion(id string) Question {
	visible := true
	return Question{
		ID: id, Group: "g1", Ecosystem: "Go", Package: "example.com/lib", Versions: []string{"v1.2.0"},
		Advisory: model.Advisory{ID: "GHSA-aaaa-bbbb-cccc", Summary: "bad", Sources: []string{"osv"}},
		Fetched:  "2026-12-24", Pool: PoolRandom, Visible: &visible,
		Regions: []Region{{Region: "eu", Exposure: ExposureReachable}},
		Label: &Label{
			Verdict: triage.Affected, Reach: triage.ReachEasy, Reason: "The handler passes user input to the call.",
			Proof: []triage.Proof{{File: "main.go", Line: 3}}, By: []string{"ali"}, Agreed: true, Version: 1,
		},
	}
}

func goodFile() File {
	other := goodQuestion("q2")
	other.Advisory.ID = "GHSA-gggg-hhhh-jjjj"
	return File{Commit: goodCommit, Notes: "notes", Questions: []Question{goodQuestion("q1"), other}}
}

func TestAnAnswerFileIsChecked(t *testing.T) {
	tests := []struct {
		name     string
		labelled bool
		change   func(f *File)
		want     string
	}{
		{"a commit that is too short", false, func(f *File) { f.Commit = "abc123" }, "commit"},
		{"a duplicate id", false, func(f *File) { f.Questions[1].ID = "q1" }, `"q1"`},
		{"a group with two packages", false, func(f *File) { f.Questions[1].Package = "example.com/other" }, `group "g1"`},
		{"a group names the question", false, func(f *File) { f.Questions[1].Package = "example.com/other" }, `"q2"`},
		{"an empty advisory id", false, func(f *File) { f.Questions[0].Advisory.ID = "" }, "advisory"},
		{"empty versions", false, func(f *File) { f.Questions[0].Versions = nil }, "versions"},
		{"pool other", false, func(f *File) { f.Questions[0].Pool = "other" }, "pool"},
		{"an exposure of maybe", false, func(f *File) { f.Questions[0].Regions[0].Exposure = "maybe" }, "exposure"},
		{"a patch outside the folder", false, func(f *File) { f.Questions[0].Made = &Made{Patch: "../x.patch", Pair: "q2"} }, "made.patch"},
		{"a patch of ./x.patch", false, func(f *File) { f.Questions[0].Made = &Made{Patch: "./x.patch", Pair: "q2"} }, "made.patch"},
		{"a patch of a/../x.patch", false, func(f *File) { f.Questions[0].Made = &Made{Patch: "a/../x.patch", Pair: "q2"} }, "made.patch"},
		{"a patch of a//x.patch", false, func(f *File) { f.Questions[0].Made = &Made{Patch: "a//x.patch", Pair: "q2"} }, "made.patch"},
		{"a patch of a backslash", false, func(f *File) { f.Questions[0].Made = &Made{Patch: `a\b.patch`, Pair: "q2"} }, "made.patch"},
		{"an absolute patch", false, func(f *File) { f.Questions[0].Made = &Made{Patch: "/etc/x.patch", Pair: "q2"} }, "made.patch"},
		{"a group with made and real questions", false, func(f *File) { f.Questions[1].Made = &Made{Patch: "x.patch", Pair: "q1"} }, `group "g1" mixes`},
		{"a pair that is not in the file", false, func(f *File) { make2(f, "q9") }, `question "q2": made.pair "q9" is not a question in this file`},
		{"a pair with itself", false, func(f *File) { make2(f, "q2") }, `question "q2": made.pair names the question itself`},
		{"a pair about another advisory", false, func(f *File) { make2(f, "q1"); f.Questions[1].Advisory.ID = "GHSA-dddd-eeee-ffff" }, `question "q2": made.pair "q1" is about`},
		{"a pair about another package", false, func(f *File) { make2(f, "q1"); f.Questions[1].Package = "example.com/other" }, `question "q2": made.pair "q1" is about`},
		{"a pair in another ecosystem", false, func(f *File) { make2(f, "q1"); f.Questions[1].Ecosystem = "npm" }, `question "q2": made.pair "q1" is about`},
		{"one advisory and package twice", false, func(f *File) { f.Questions[1].Advisory.ID = f.Questions[0].Advisory.ID }, `questions "q1" and "q2"`},
		{"one package in two spellings", false, func(f *File) {
			f.Questions[1].Advisory.ID, f.Questions[1].Group, f.Questions[1].Package = f.Questions[0].Advisory.ID, "g2", "Example-com/lib"
		}, `questions "q1" and "q2"`},
		{"one patch for two questions", false, func(f *File) {
			make2(f, "q1")
			third := f.Questions[1]
			third.ID = "q3"
			f.Questions = append(f.Questions, third)
		}, `questions "q2" and "q3"`},
		{"a group that is partly held out", false, func(f *File) { f.Questions[1].HeldOut = true }, `group "g1" is only partly held out, such as "q1" and "q2"`},
		{"a group in two pools", false, func(f *File) { f.Questions[1].Pool = PoolEnriched }, `group "g1" is in two pools, such as "q1" and "q2"`},
		{"a proof in ./main.go", false, func(f *File) { f.Questions[0].Label.Proof[0].File = "./main.go" }, `question "q1": label: the proof names "./main.go"`},
		{"a proof outside the project", false, func(f *File) { f.Questions[0].Label.Proof[0].File = "../main.go" }, `question "q1": label: the proof names "../main.go"`},
		{"an empty group", false, func(f *File) { f.Questions[1].Group = "" }, `question "q2": group is empty`},
		{"a bad day", false, func(f *File) { f.Questions[0].Fetched = "24/12/2026" }, "fetched"},
		{"no label when labelled", true, func(f *File) { f.Questions[0].Label = nil }, "no label"},
		{"no visible when labelled", true, func(f *File) { f.Questions[0].Visible = nil }, "visible"},
		{"affected without a proof", true, func(f *File) { f.Questions[0].Label.Proof = nil }, `"affected" needs a proof`},
		{"nobody labelled it", true, func(f *File) { f.Questions[0].Label.By = nil }, "by"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := goodFile()
			tt.change(&f)
			err := f.Validate(tt.labelled)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error = %v, want one that contains %q", err, tt.want)
			}
		})
	}
}

// make2 makes the second question of a good file one that a patch made about the
// advisory of the first, in a group of its own.
func make2(f *File, pair string) {
	f.Questions[1].Group, f.Questions[1].Made = "g1-made", &Made{Patch: "patches/q2.patch", Pair: pair}
	f.Questions[1].Advisory.ID = f.Questions[0].Advisory.ID
}

func TestAMadeQuestionPairsWithARealOrAMadeOne(t *testing.T) {
	f := goodFile()
	make2(&f, "q1")
	f.Questions[1].Package = "Example.com/Lib" // people write one name in several ways
	if err := f.Validate(true); err != nil {
		t.Errorf("a pair with a real question: %v", err)
	}
	f.Questions[0].Group, f.Questions[0].Made = "g1-other", &Made{Patch: "patches/q1.patch", Pair: "q2"}
	if err := f.Validate(true); err != nil {
		t.Errorf("two made questions that pair each other: %v", err)
	}
}

func TestAnUnlabelledFileNeedsNoLabels(t *testing.T) {
	f := goodFile()
	f.Questions[0].Label, f.Questions[0].Visible = nil, nil
	if err := f.Validate(false); err != nil {
		t.Fatal(err)
	}
	if err := f.Validate(true); err == nil {
		t.Fatal("a labelled file without a label passed")
	}
}

func TestAGoodAnswerFileLoads(t *testing.T) {
	want := goodFile()
	make2(&want, "q1")
	data, err := json.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "answers.json"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	got, err := Load(root, "answers.json")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("loaded %+v, want %+v", got, want)
	}
	if err := got.Validate(true); err != nil {
		t.Fatal(err)
	}
}

func TestALoadedFileRejectsMistakes(t *testing.T) {
	dir := t.TempDir()
	good, _ := json.Marshal(goodFile())
	files := map[string]string{
		"typo.json":     strings.Replace(string(good), `"pool"`, `"poool"`, 1),
		"two.json":      string(good) + string(good),
		"nocommit.json": `{"questions":[]}`,
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	for name := range files {
		if _, err := Load(root, name); err == nil {
			t.Errorf("%s loaded", name)
		}
	}
	if _, err := Load(root, "../answers.json"); err == nil {
		t.Error("a file outside the folder loaded")
	}
}

func TestOnlyAffectedAndNotSureQuestionsAreEligible(t *testing.T) {
	for verdict, want := range map[triage.Verdict]bool{triage.Affected: true, triage.NotSure: true, triage.NotAffected: false} {
		q := Question{Label: &Label{Verdict: verdict}}
		if q.Eligible() != want {
			t.Errorf("%q: eligible = %v", verdict, !want)
		}
	}
	if (Question{}).Eligible() {
		t.Error("a question without a label is eligible")
	}
}

func TestAProofMayBeInAFolderOrOnlyASearch(t *testing.T) {
	f := goodFile()
	label := f.Questions[0].Label
	label.Verdict, label.Reach = triage.NotAffected, ""
	label.Proof = []triage.Proof{{File: "src/web/main.go", Line: 3}, {Search: "lib.Call"}}
	if err := f.Validate(true); err != nil {
		t.Error(err)
	}
}
