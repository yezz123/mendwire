package inventory

import (
	"slices"
	"testing"
	"testing/fstest"
)

func TestInstalled(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		folder, file string
		want         bool
	}{
		{"node_modules", "ui/index.js", true},
		{"web/node_modules", "ui/index.js", true},
		{"lib/site-packages", "ui.py", true},
		{"src", "modules.txt", false},
		{"env", "pyvenv.cfg", true},
		{"env", "production.yml", false},
		{"venv", "pyvenv.cfg", true},
		{"tools/venv", "create.py", false},
		{"vendor", "modules.txt", true},
		{"vendor", "autoload.php", true},
		{"vendor", "itoa/.cargo-checksum.json", true},
		{"services/vendor", "package-lock.json", false},
		{"services/vendor", "orders/modules.txt", false},
		{"vendor/bundle", "ruby/3.4.0/gems/rake-13.3.1/Rakefile", true},
		{"cmd/bundle", "main.go", false},
		{"target", "CACHEDIR.TAG", true},
		{"target", "maven-status/compile/files.lst", true},
		{"target", "scala-3.7.4/classes/App.class", true},
		{"apps/target", "Dockerfile", false},
		{"app/[id]/vendor", "modules.txt", true},
		{"app/[id]/vendor", "page.tsx", false},
	} {
		if got := Installed(fstest.MapFS{tt.folder + "/" + tt.file: {}}, tt.folder); got != tt.want {
			t.Errorf("%s with %s: installed = %v", tt.folder, tt.file, got)
		}
	}
}

// Vendor is also the name of a business partner, and target that of a shop.
func TestProjectReadsOwnFoldersWithNamesOfTools(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	for _, folder := range []string{"services/vendor", "vendor/lib", "vendor/bundle/ruby/3.4.0/gems/lib", "apps/target", "api/target/debug", "env", "node_modules/lib"} {
		writeFile(t, dir, folder+"/package-lock.json", `{"packages":{"node_modules/ui":{"version":"1.0.0"}}}`)
	}
	writeFile(t, dir, "api/target/CACHEDIR.TAG", "")
	writeFile(t, dir, "env/pyvenv.cfg", "")
	result, err := Project(dir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"apps/target/package-lock.json", "services/vendor/package-lock.json", "vendor/lib/package-lock.json"}; !slices.Equal(result.Files, want) {
		t.Errorf("read %q, want %q", result.Files, want)
	}
}
