package trial

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/yezz123/mendwire/internal/config"
)

func TestATestedModelIsRemembered(t *testing.T) {
	t.Parallel()
	name := filepath.Join(t.TempDir(), "mendwire", "models.json")
	here := config.Model{Provider: config.Provider{Name: "local", URL: "http://localhost:11434/v1"}, ID: "m"}
	moved := here
	moved.Provider.URL = "http://localhost:8000/v1"
	knows := func(model config.Model, changes bool) bool {
		t.Helper()
		tests, err := Tests(name)
		if err != nil {
			t.Fatal(err)
		}
		return Knows(tests, model, changes)
	}
	if knows(here, false) {
		t.Error("nobody has tested it")
	}
	if err := Remember(name, here, Verdict{Triage: true}, time.Now()); err != nil {
		t.Fatal(err)
	}
	if !knows(here, false) || knows(here, true) || knows(moved, false) {
		t.Error("it passed triage, and nothing else, and only there")
	}
	if err := Remember(name, here, Verdict{Changes: true}, time.Now()); err != nil {
		t.Fatal(err)
	}
	if knows(here, false) || !knows(here, true) {
		t.Error("the last test counts")
	}
}

func TestABrokenListOfTestsIsReplaced(t *testing.T) {
	t.Parallel()
	name := filepath.Join(t.TempDir(), "models.json")
	model := config.Model{Provider: config.Provider{Name: config.Anthropic}, ID: "m"}
	for _, content := range []string{"{", "null", `["m"]`} {
		if err := os.WriteFile(name, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := Remember(name, model, Verdict{Triage: true}, time.Now()); err != nil {
			t.Fatal(err)
		}
		if tests, err := Tests(name); err != nil || !Knows(tests, model, false) {
			t.Errorf("after %s: %v, %v", content, tests, err)
		}
	}
	if err := Remember("", model, Verdict{}, time.Now()); err != nil {
		t.Errorf("without a place for it: %v", err)
	}
}
