package agent

import (
	"fmt"
	"io/fs"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/yezz123/mendwire/internal/glob"
)

// private lists files that usually hold passwords or keys. They are not in a
// good repository, but may lie in a folder on somebody's computer.
var private = []string{
	"**/.env", "**/.env.*", "**/.envrc", "**/.netrc", "**/.npmrc", "**/.pypirc", "**/.pgpass", "**/.git-credentials", "**/.git",
	"**/.aws/credentials", "**/.docker/config.json", "**/.kube/config", "**/.ssh",
	"**/id_rsa", "**/id_dsa", "**/id_ecdsa", "**/id_ecdsa_sk", "**/id_ed25519", "**/id_ed25519_sk",
	"**/*.pem", "**/*.key", "**/*.p12", "**/*.pfx", "**/*.jks", "**/*.keystore",
}

var harmless = []string{"**/.env.example", "**/.env.sample", "**/.env.template", "**/.env.dist"}

func hidden(name string) bool {
	name = strings.ToLower(name)
	return glob.MatchAny(private, name) && !glob.MatchAny(harmless, name)
}

// inside cleans up a path that the model gave. It refuses links and other names
// for a file, which could lead to one that has to stay closed.
func (w *workspace) inside(name string) (string, error) {
	clean := path.Clean(filepath.ToSlash(strings.TrimSpace(name)))
	if name == "" || clean == "." || !filepath.IsLocal(clean) {
		return "", fmt.Errorf("%q is not a file of the project; paths start at its top folder, for example src/app.py", name)
	}
	if hidden(clean) {
		return "", fmt.Errorf("%s may hold passwords or keys, so it stays closed", clean)
	}
	for part := clean; part != "."; part = path.Dir(part) {
		info, err := w.root.Lstat(part)
		switch {
		case err != nil: // it may become a new file
		case info.Mode()&fs.ModeSymlink != 0:
			return "", fmt.Errorf("%s is a link; use the file it points to", part)
		case !w.listed(part):
			return "", fmt.Errorf("there is no file %s; use the exact names that %s shows", part, listTool)
		}
	}
	return clean, nil
}

// listed reports whether a folder has a file under exactly this name. macOS and
// Windows also open it under others, such as id_rſa for id_rsa, and the rules
// for private and protected files would not know those.
func (w *workspace) listed(name string) bool {
	entries, _ := fs.ReadDir(w.root.FS(), path.Dir(name)) // a folder that cannot be read has no names
	return slices.ContainsFunc(entries, func(entry fs.DirEntry) bool { return entry.Name() == path.Base(name) })
}
