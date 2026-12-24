package fix

import (
	"os"
	"path/filepath"
	"testing"
)

func TestReadFileStaysInTheProject(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	write(t, dir, "outside.json", "{}")
	write(t, dir, "project/package.json", "{}")
	project := filepath.Join(dir, "project")
	if err := os.Symlink("../outside.json", filepath.Join(project, "link.json")); err != nil {
		t.Skip(err) // Windows allows it only to some users
	}
	for name, want := range map[string]string{"package.json": "{}", "link.json": "", "missing.json": ""} {
		if got := string(readFile(project, name)); got != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}
}
