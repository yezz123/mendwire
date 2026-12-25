package memory

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

var today = time.Date(2026, 12, 24, 13, 0, 0, 0, time.UTC)

// save stores facts, and fails the test when it cannot.
func save(t *testing.T, folder, repository string, now time.Time, facts ...Fact) {
	t.Helper()
	if err := Save(folder, repository, facts, now); err != nil {
		t.Fatal(err)
	}
}

// texts returns what the facts about a repository say.
func texts(t *testing.T, folder, repository string, now time.Time) []string {
	t.Helper()
	facts, err := Load(folder, repository, now)
	if err != nil {
		t.Fatal(err)
	}
	var list []string
	for _, fact := range facts {
		list = append(list, fact.Text)
	}
	return list
}

// about returns a fact that differs from others only in its text.
func about(text string) Fact {
	fact := uploads
	fact.Text = text
	return fact
}

func TestAFactOutlivesTheRun(t *testing.T) {
	t.Parallel()
	folder := filepath.Join(t.TempDir(), "mendwire", "team")
	if facts, err := Load(folder, "acme/web", today); err != nil || len(facts) > 0 {
		t.Errorf("a new memory holds %+v, %v", facts, err)
	}
	save(t, folder, "acme/web", today, uploads)
	want := uploads
	want.Learned = "2026-12-24"
	facts, err := Load(folder, "Acme/Web", today) // GitHub takes both for one name
	if err != nil || !slices.Equal(facts, []Fact{want}) {
		t.Errorf("got %+v, %v", facts, err)
	}
	if name := filepath.Base(path(folder, "acme/web")); !strings.HasPrefix(name, "v1-") {
		t.Errorf("the file is %s, and a newer Mendwire would replace it", name)
	}
	data, err := os.ReadFile(path(folder, "acme/web"))
	if err != nil || !strings.Contains(string(data), `"version": 1`) || !strings.Contains(string(data), `"repository": "acme/web"`) {
		t.Errorf("the file holds %s, %v", data, err)
	}
	if entries, _ := os.ReadDir(folder); len(entries) != 1 {
		t.Errorf("the folder holds %v", entries)
	}
}

func TestOnlyTheOwnerCanReadTheMemory(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("Windows has no such modes")
	}
	folder := filepath.Join(t.TempDir(), "team")
	save(t, folder, "acme/web", today, uploads)
	for name, want := range map[string]os.FileMode{folder: 0o700, path(folder, "acme/web"): 0o600} {
		if info, err := os.Stat(name); err != nil || info.Mode().Perm() != want {
			t.Errorf("%s: %v, %v", name, info.Mode(), err)
		}
	}
}

func TestTwoRepositoriesNeverShareAFile(t *testing.T) {
	t.Parallel()
	folder := t.TempDir()
	root := filepath.Join(folder, "code") // a project without a name goes by its folder
	names := []string{"a/b-c", "a-b/c", "a/b", "a/b.json", "a.b/c", "../a/b", filepath.Join(root, "web"), filepath.Join(root, "Web")}
	for _, name := range names {
		save(t, folder, name, today, about("about "+name))
	}
	for _, name := range names {
		if got := texts(t, folder, name, today); !slices.Equal(got, []string{"about " + name}) {
			t.Errorf("%s knows %q", name, got)
		}
		if file := path(folder, name); filepath.Dir(file) != folder || strings.Trim(filepath.Base(file), "v-0123456789abcdef.json") != "" {
			t.Errorf("%s is kept in %s", name, file)
		}
	}
}

func TestAFactLivesForNinetyDays(t *testing.T) {
	t.Parallel()
	folder := t.TempDir()
	save(t, folder, "acme/web", today, about("old"))
	last, over := today.AddDate(0, 0, 89), today.AddDate(0, 0, 90)
	if got := texts(t, folder, "acme/web", last); !slices.Equal(got, []string{"old"}) {
		t.Errorf("on the last day it knows %q", got)
	}
	if got := texts(t, folder, "acme/web", over); len(got) > 0 {
		t.Errorf("after 90 days it knows %q", got)
	}
	// Two computers can disagree about the day. But a fact from far ahead would
	// never end.
	if got := texts(t, folder, "acme/web", today.AddDate(0, 0, -1)); !slices.Equal(got, []string{"old"}) {
		t.Errorf("with a clock that is a day behind it knows %q", got)
	}
	if got := texts(t, folder, "acme/web", today.AddDate(0, 0, -2)); len(got) > 0 {
		t.Errorf("two days before it was learned it knows %q", got)
	}
	save(t, folder, "acme/web", last, about("OLD")) // stated again, it starts a new life
	save(t, folder, "acme/web", over, about("new"))
	if got := texts(t, folder, "acme/web", over); !slices.Equal(got, []string{"OLD", "new"}) {
		t.Errorf("it knows %q", got)
	}
}

func TestAClockThatIsADayBehindDeletesNothing(t *testing.T) {
	t.Parallel()
	folder := t.TempDir()
	save(t, folder, "acme/web", today, about("one"), about("two"))
	save(t, folder, "acme/web", today.AddDate(0, 0, -1), about("three"))
	if got := texts(t, folder, "acme/web", today); !slices.Equal(got, []string{"three", "one", "two"}) {
		t.Errorf("it knows %q", got)
	}
}

// It may only be closed at this moment, and what it holds must not get lost.
func TestAFileThatCannotBeReadIsNotReplaced(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("here a file cannot be closed to its owner")
	}
	folder := t.TempDir()
	save(t, folder, "acme/web", today, about("old"))
	file := path(folder, "acme/web")
	if err := os.Chmod(file, 0); err != nil {
		t.Fatal(err)
	}
	if err := Save(folder, "acme/web", []Fact{about("new")}, today); !errors.Is(err, fs.ErrPermission) {
		t.Errorf("the save says %v", err)
	}
	if err := os.Chmod(file, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := texts(t, folder, "acme/web", today); !slices.Equal(got, []string{"old"}) {
		t.Errorf("it knows %q", got)
	}
}

func TestAQuoteIsNeverWritten(t *testing.T) {
	t.Parallel()
	folder := t.TempDir()
	fact := uploads
	fact.Quote = "DB_PASSWORD = 'correct-horse-battery'"
	save(t, folder, "acme/web", today, fact)
	data, err := os.ReadFile(path(folder, "acme/web"))
	if err != nil || strings.Contains(string(data), "correct-horse-battery") || strings.Contains(strings.ToLower(string(data)), "quote") {
		t.Errorf("the file holds %s, %v", data, err)
	}
}

func TestTheOldestFactsMakeRoom(t *testing.T) {
	t.Parallel()
	folder := t.TempDir()
	var many []Fact
	for i := range MaxFacts {
		many = append(many, about(fmt.Sprint("fact ", i)))
	}
	save(t, folder, "acme/web", today, many...)
	save(t, folder, "acme/web", today.AddDate(0, 0, 1), about("one more"), about("fact 7"))
	got := texts(t, folder, "acme/web", today.AddDate(0, 0, 1))
	if len(got) != MaxFacts || got[0] != "fact 1" || slices.Index(got, "fact 7") != MaxFacts-1 || got[MaxFacts-2] != "one more" {
		t.Errorf("%d facts, from %q to %q", len(got), got[0], got[len(got)-2:])
	}
}

// decided returns a decision about one pull request, from some days before today.
func decided(number, days int) Fact {
	fact := closed
	fact.Link = fmt.Sprintf("https://github.com/acme/web/pull/%d", number)
	fact.Text, fact.Learned = fmt.Sprintf("Number %d was closed without merging.", number), today.AddDate(0, 0, -days).Format(time.DateOnly)
	return fact
}

// What GitHub says today is all that counts: a pull request can be open again.
func TestDecisionsTakeThePlaceOfThoseBefore(t *testing.T) {
	t.Parallel()
	folder := filepath.Join(t.TempDir(), "decisions")
	decide := func(decisions ...Fact) {
		t.Helper()
		if err := Decide(folder, "acme/web", decisions, today); err != nil {
			t.Fatal(err)
		}
	}
	decide(decided(2, 3), decided(1, 9))
	save(t, folder, "acme/web", today, uploads)
	changed := decided(2, 3)
	changed.Text += " `ana` wrote: \"too early\""
	noDay := decided(4, 1)
	noDay.Learned = "yesterday"
	decide(changed, decided(3, MaxDays+1), noDay) // the last two are too old and wrong
	learned := uploads
	learned.Learned = "2026-12-24"
	facts, err := Load(folder, "Acme/Web", today)
	if err != nil || !slices.Equal(facts, []Fact{changed, learned}) {
		t.Errorf("got %+v, %v", facts, err)
	}
	data, err := os.ReadFile(path(folder, "acme/web"))
	if err != nil || strings.Count(string(data), `"proof"`) != 1 || strings.Count(string(data), `"file"`) != 1 || strings.Count(string(data), `"link"`) != 1 {
		t.Errorf("the file holds %s, %v", data, err)
	}
	decide()
	if got := texts(t, folder, "acme/web", today); !slices.Equal(got, []string{uploads.Text}) {
		t.Errorf("without a decision it knows %q", got)
	}
}

// Without a file nobody knows what people decided, and with an empty one there is
// nothing to know. Whoever mixes the two up deletes decisions.
func TestAFileWithoutDecisionsSaysThatThereAreNone(t *testing.T) {
	t.Parallel()
	folder := filepath.Join(t.TempDir(), "decisions")
	review := func(repository string, want []Fact, wantKnown bool, wantLeft int, wantErr string) {
		t.Helper()
		got, known, left, err := Decided(folder, repository, today)
		if !slices.Equal(got, want) || known != wantKnown || left != wantLeft || (err == nil) != (wantErr == "") || (err != nil && !strings.Contains(err.Error(), wantErr)) {
			t.Errorf("%s: %+v, known %v, %d left out, %v", repository, got, known, left, err)
		}
	}
	review("acme/web", nil, false, 0, "")
	if err := Decide(folder, "acme/web", nil, today); err != nil {
		t.Fatal(err)
	}
	review("Acme/Web", nil, true, 0, "")
	review("acme/api", nil, false, 0, "")

	facts := []Fact{decided(1, 3), decided(2, MaxDays), learned("Published, and still no decision.", 1)}
	if err := write(path(folder, "acme/web"), file{Version: version, Repository: "acme/web", Decided: true, Facts: facts}); err != nil {
		t.Fatal(err)
	}
	review("acme/web", facts[:1], true, 2, "")

	// A team that saves its facts later knows nothing about them, and one that saved
	// some before did not ask.
	save(t, folder, "acme/web", today, uploads)
	review("acme/web", facts[:1], true, 2, "")
	save(t, folder, "acme/api", today, uploads)
	review("acme/api", nil, false, 1, "")

	for content, want := range map[string]string{
		`{"version": 1, "repos`:                                 "it is broken",
		`{"version": 2, "repository": "acme/web", "facts": []}`: "it has the version 2",
		`{"version": 1, "repository": "acme/api", "facts": []}`: "it is about another repository",
	} {
		if err := os.WriteFile(path(folder, "acme/web"), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		review("acme/web", nil, false, 0, want)
	}
}

// Whoever writes a file could put the words of a stranger into it, with a link to
// their own page.
func TestADecisionIsAboutItsOwnRepository(t *testing.T) {
	t.Parallel()
	folder := t.TempDir()
	good := decided(1, 3)
	good.Link = "https://github.com/Acme/Web/pull/1"
	facts := []Fact{good}
	for i, link := range []string{"https://github.com/acme/api/pull/7", "https://github.com/evil/acme/web/pull/7", "https://github.com/acme/web-app/pull/7", "https://evil.test/acme/web/pull/7"} {
		foreign := decided(i, 1)
		foreign.Link = link
		facts = append(facts, foreign)
		if err := Decide(folder, "acme/web", []Fact{good, foreign}, today); err == nil || !strings.Contains(err.Error(), link) {
			t.Errorf("%s is written down: %v", link, err)
		}
	}
	if _, known, _, err := Decided(folder, "acme/web", today); known || err != nil {
		t.Errorf("there is a file: %v", err)
	}
	if err := write(path(folder, "acme/web"), file{Version: version, Repository: "acme/web", Facts: facts}); err != nil {
		t.Fatal(err)
	}
	if got, err := Load(folder, "acme/web", today); err != nil || !slices.Equal(got, []Fact{good}) {
		t.Errorf("got %+v, %v", got, err)
	}
	if kept, err := Put(folder, "acme/web", facts, today); kept != 1 || err != nil {
		t.Errorf("%d come from a database, %v", kept, err)
	}
}

// The code of a project can write into the folder as soon as it runs.
func TestASnapshotOfDecisionsStaysAsItIs(t *testing.T) {
	t.Parallel()
	folder := t.TempDir()
	for name, number := range map[string]int{"acme/web": 1, "other/one": 2} {
		one := decided(number, 3)
		one.Link = fmt.Sprintf("https://github.com/%s/pull/%d", name, number)
		if err := Decide(folder, name, []Fact{one}, today); err != nil {
			t.Fatal(err)
		}
	}
	save(t, folder, "acme/web", today, uploads)
	if err := os.WriteFile(path(folder, "acme/api"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	snapshot := DecisionsIn(folder, []string{"Acme/Web", "acme/api", "acme/new"}, today)
	if err := Decide(folder, "acme/web", []Fact{decided(666, 0)}, today); err != nil {
		t.Fatal(err)
	}
	if got := snapshot.About("acme/web"); !slices.Equal(got, []Fact{decided(1, 3)}) {
		t.Errorf("got %+v", got)
	}
	for _, name := range []string{"acme/api", "acme/new", "other/one"} {
		if got := snapshot.About(name); len(got) > 0 {
			t.Errorf("%s has %+v", name, got)
		}
	}
	if got := Decisions(nil).About("acme/web"); len(got) > 0 {
		t.Errorf("nothing has %+v", got)
	}
}

// Otherwise a run with many facts, or with hostile code, would push out what people
// decided.
func TestDecisionsHaveRoomOfTheirOwn(t *testing.T) {
	t.Parallel()
	folder := t.TempDir()
	var many, decisions []Fact
	for i := range MaxFacts + 1 {
		many = append(many, about(fmt.Sprint("fact ", i)))
	}
	for i := range MaxDecisions + 1 {
		decisions = append(decisions, decided(i, 80-i))
	}
	if err := Decide(folder, "acme/web", decisions, today); err != nil {
		t.Fatal(err)
	}
	save(t, folder, "acme/web", today, many...)
	got := texts(t, folder, "acme/web", today)
	if len(got) != MaxFacts+MaxDecisions || got[0] != decisions[1].Text || got[MaxDecisions] != "fact 1" {
		t.Errorf("%d facts, from %q", len(got), got[:min(len(got), MaxDecisions+1)])
	}
}

func TestAFileThatCannotBeUsedIsAnEmptyMemory(t *testing.T) {
	t.Parallel()
	proof := ProofOf("a.go", "upload()")
	fact := `{"kind":"entry","text":"Uploads.","file":"a.go","line":1,"proof":"` + proof + `","learned":"2026-12-24"}`
	quoted := `{"kind":"entry","text":"Quoted.","file":"a.go","line":1,"quote":"upload()","learned":"2026-12-24"}`
	for name, tt := range map[string]struct{ content, want string }{
		"broken":                   {`{"version":1,"repository":"acme/web","facts":[`, "it is broken"},
		"of a newer version":       {`{"version":2,"repository":"acme/web","facts":[` + fact + `]}`, "version 2"},
		"without a version":        {`{"repository":"acme/web","facts":[` + fact + `]}`, "version 0"},
		"of another repository":    {`{"version":1,"repository":"acme/api","facts":[` + fact + `]}`, "another repository"},
		"huge":                     {`{"version":1,"repository":"acme/web","facts":[` + fact + `]}` + strings.Repeat(" ", maxFile), "too large"},
		"a folder with its name":   {"", "not a file"},
		"right, so this can fail":  {`{"version":1,"repository":"acme/web","facts":[` + fact + `]}`, ""},
		"with facts of wrong form": {`{"version":1,"repository":"acme/web","facts":[` + fact + `,{"kind":"entry"},` + strings.Replace(fact, proof, token, 1) + `,` + quoted + `]}`, ""},
	} {
		folder := t.TempDir()
		file := path(folder, "acme/web")
		err := os.Mkdir(file, 0o700)
		if tt.content != "" {
			err = os.Remove(file)
			if err == nil {
				err = os.WriteFile(file, []byte(tt.content), 0o600)
			}
		}
		if err != nil {
			t.Fatal(err)
		}
		facts, err := Load(folder, "acme/web", today)
		switch {
		case tt.want == "":
			if err != nil || len(facts) != 1 {
				t.Errorf("%s: %+v, %v", name, facts, err)
			}
			continue
		case err == nil || !strings.Contains(err.Error(), tt.want) || len(facts) > 0:
			t.Errorf("%s: %+v, %v", name, facts, err)
		}
		if tt.content == "" {
			continue // nothing can be written in the place of a folder
		}
		save(t, folder, "acme/web", today, about("a new start"))
		if got := texts(t, folder, "acme/web", today); !slices.Equal(got, []string{"a new start"}) {
			t.Errorf("%s: afterwards it knows %q", name, got)
		}
	}
}

func TestTwoTeamsThatFinishTogetherBothKeepTheirFacts(t *testing.T) {
	t.Parallel()
	folder := filepath.Join(t.TempDir(), "team")
	const teams = 20
	var running sync.WaitGroup
	for i := range teams {
		running.Go(func() {
			if err := Save(folder, "acme/web", []Fact{about(fmt.Sprint("team ", i))}, today); err != nil {
				t.Error(err)
			}
		})
	}
	running.Wait()
	if got := texts(t, folder, "acme/web", today); len(got) != teams {
		t.Errorf("%d of %d facts were kept: %q", len(got), teams, got)
	}
}

func TestASaveThatFailsLeavesTheOldFacts(t *testing.T) {
	t.Parallel()
	folder := filepath.Join(t.TempDir(), "team")
	if err := os.WriteFile(folder, nil, 0o600); err != nil { // a file in the place of the folder
		t.Fatal(err)
	}
	if err := Save(folder, "acme/web", []Fact{uploads}, today); err == nil {
		t.Error("nothing says that the facts are lost")
	}
}
