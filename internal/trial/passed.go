package trial

import (
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/yezz123/mendwire/internal/config"
)

// Passed is what a test of a model found out.
type Passed struct {
	// URL is where the model ran. Another server can have another model with the
	// same name.
	URL     string    `json:"url,omitempty"`
	Tested  time.Time `json:"tested"`
	Triage  bool      `json:"triage"`
	Changes bool      `json:"changes"`
}

const maxTests = 1 << 20 // bytes of the file

// File is where this computer keeps the tests, or "" when it has no place for them.
// It is never in a checkout, where a stranger could write that a model is good.
func File() string {
	dir, err := os.UserCacheDir()
	if err != nil {
		return ""
	}
	return filepath.Join(dir, "mendwire", "models.json")
}

// Tests returns the last test of each model, by its name. Nothing is known without a
// file.
func Tests(name string) (map[string]Passed, error) {
	file, err := os.Open(name)
	if errors.Is(err, fs.ErrNotExist) || name == "" {
		return map[string]Passed{}, nil
	}
	if err != nil {
		return nil, err
	}
	defer file.Close()
	tests := map[string]Passed{}
	if err := json.NewDecoder(io.LimitReader(file, maxTests)).Decode(&tests); err != nil {
		return nil, err
	}
	return tests, nil
}

// Remember keeps how the test of a model ended. A file that cannot be read makes
// room for a new one: it only holds what a test can find out again.
func Remember(name string, model config.Model, verdict Verdict, now time.Time) (err error) {
	if name == "" {
		return nil
	}
	tests, err := Tests(name)
	if err != nil || tests == nil {
		tests = map[string]Passed{}
	}
	tests[model.String()] = Passed{URL: model.Provider.URL, Tested: now.UTC().Truncate(time.Second), Triage: verdict.Triage, Changes: verdict.Changes}
	data, err := json.MarshalIndent(tests, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(name), 0o700); err != nil {
		return err
	}
	return os.WriteFile(name, append(data, '\n'), 0o600)
}

// Knows reports whether a model passed the test for what it shall do.
func Knows(tests map[string]Passed, model config.Model, changes bool) bool {
	test, tested := tests[model.String()]
	if !tested || test.URL != model.Provider.URL {
		return false
	}
	if changes {
		return test.Changes
	}
	return test.Triage
}
