package memory

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

// learned returns a fact as a database holds it, from some days before today.
func learned(text string, days int) Fact {
	fact := about(text)
	fact.Learned = today.AddDate(0, 0, -days).Format(time.DateOnly)
	return fact
}

func TestFactsFromADatabaseKeepTheirDays(t *testing.T) {
	t.Parallel()
	folder := filepath.Join(t.TempDir(), "facts")
	old, last, over := learned("old", 40), learned("last day", 89), learned("over", 90)
	keyed, wrong := learned("with "+token, 3), learned("no proof", 2)
	wrong.Proof = ""
	kept, err := Put(folder, "acme/web", []Fact{old, wrong, over, last, keyed}, today)
	if err != nil || kept != 3 {
		t.Fatalf("%d facts are kept, %v", kept, err)
	}
	keyed.Text = "with [removed]"
	if facts, err := Load(folder, "Acme/Web", today); err != nil || !slices.Equal(facts, []Fact{last, old, keyed}) {
		t.Errorf("got %+v, %v", facts, err)
	}
	// What a run learns joins them, as it joins those of an earlier run.
	save(t, folder, "acme/web", today, about("new"))
	if got := texts(t, folder, "acme/web", today); !slices.Equal(got, []string{"last day", "old", "with [removed]", "new"}) {
		t.Errorf("after the run it knows %q", got)
	}
}

func TestARepositoryWithoutFactsGetsNoFile(t *testing.T) {
	t.Parallel()
	folder := t.TempDir()
	if kept, err := Put(folder, "acme/web", []Fact{learned("over", 90)}, today); kept != 0 || err != nil {
		t.Errorf("%d facts are kept, %v", kept, err)
	}
	if entries, err := os.ReadDir(folder); err != nil || len(entries) > 0 {
		t.Errorf("the folder holds %v, %v", entries, err)
	}
}

func TestAReviewCountsWhatItLeavesOut(t *testing.T) {
	t.Parallel()
	folder := t.TempDir()
	facts := []Fact{learned("good", 1), learned("over", 90), learned("ahead", -2)}
	facts = append(facts, slices.Repeat([]Fact{learned("many", 0)}, MaxFacts)...)
	if err := write(path(folder, "acme/web"), file{Version: version, Repository: "acme/web", Facts: facts}); err != nil {
		t.Fatal(err)
	}
	got, left, err := Review(folder, "acme/web", today)
	if err != nil || len(got) != MaxFacts || left != 3 {
		t.Errorf("%d facts and %d left out, %v", len(got), left, err)
	}
	if got, left, err := Review(folder, "acme/api", today); len(got)+left > 0 || err != nil {
		t.Errorf("a repository without a file has %+v and %d left out, %v", got, left, err)
	}
}

// The folder of a run can hold anything, because the run executes other people's
// code.
func TestALinkInAFolderIsNotFollowed(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("links need a special right there")
	}
	folder, elsewhere := t.TempDir(), t.TempDir()
	save(t, elsewhere, "acme/web", today, about("elsewhere"))
	if err := os.Symlink(path(elsewhere, "acme/web"), path(folder, "acme/web")); err != nil {
		t.Fatal(err)
	}
	if facts, _, err := Review(folder, "acme/web", today); err == nil || !strings.Contains(err.Error(), "not a file") {
		t.Errorf("got %+v, %v", facts, err)
	}
}

func TestFilesAboutOthersAreCounted(t *testing.T) {
	t.Parallel()
	folder := t.TempDir()
	for _, name := range []string{"acme/web", "acme/api", "evil/other"} {
		save(t, folder, name, today, uploads)
	}
	if err := os.WriteFile(filepath.Join(folder, "README"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if others, err := Others(folder, []string{"Acme/Web", "acme/api", "acme/new"}); others != 2 || err != nil {
		t.Errorf("%d others, %v", others, err)
	}
	if _, err := Others(filepath.Join(folder, "nowhere"), nil); err == nil {
		t.Error("nothing says that the folder is missing")
	}
}
