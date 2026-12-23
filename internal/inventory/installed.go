package inventory

import (
	"io/fs"
	"path"
	"slices"
	"strings"
)

// installed are the folders that package managers and builds fill. Some names
// also suit a folder with own code. Those count only with one of the files in
// them that the tool leaves behind.
var installed = map[string][]string{
	".git": nil, "node_modules": nil, "site-packages": nil, "__pycache__": nil,
	".venv": nil, ".tox": nil, ".nox": nil, ".next": nil,

	"venv":   {"pyvenv.cfg"},
	"env":    {"pyvenv.cfg"},
	"vendor": {"modules.txt", "autoload.php", "*/.cargo-checksum.json"}, // Go, Composer, Cargo
	"bundle": {"*/*/gems"},                                              // Bundler
	"target": {"CACHEDIR.TAG", "maven-*", "scala-*"},                    // Cargo, Maven, sbt
}

var literal = strings.NewReplacer(`\`, `\\`, `*`, `\*`, `?`, `\?`, `[`, `\[`)

// Installed reports whether a folder holds installed packages or built files,
// and nothing of the project's own.
func Installed(files fs.FS, folder string) bool {
	marks, known := installed[path.Base(folder)]
	if len(marks) == 0 {
		return known
	}
	return slices.ContainsFunc(marks, func(mark string) bool {
		found, _ := fs.Glob(files, literal.Replace(folder)+"/"+mark)
		return len(found) > 0
	})
}
