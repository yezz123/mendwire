package fix

import (
	"cmp"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"
)

var npm = tool{
	program:  "npm",
	attempts: []step{npmUpdate, npmInstall},
	sync:     []step{always(append([]string{"install"}, npmFlags...)...)},
}

var npmFlags = []string{"--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund"}

func npmUpdate(r request) ([][]string, error) {
	return [][]string{append([]string{"update", r.name}, npmFlags...)}, nil
}

// npmInstall changes what the project and its workspaces ask for. Each new
// version follows from the one that this package.json gets now, not from one
// that another package brings along.
func npmInstall(r request) ([][]string, error) {
	var lock npmLockfile
	if !r.readJSON(path.Base(r.file), &lock) {
		return nil, nil
	}
	var commands [][]string
	for _, folder := range lock.manifests() {
		var manifest npmManifest
		if !r.readJSON(path.Join(folder, "package.json"), &manifest) {
			continue
		}
		requirement, direct := manifest.requirement(r.name)
		to := r.fix(lock.version(folder, r.name))
		if !direct || to == "" {
			continue
		}
		install := append([]string{"install", r.name + "@" + to}, npmFlags...)
		if folder != "" { // as a folder, it would also mean the workspaces right below it
			install = append(install, "--workspace="+cmp.Or(manifest.Name, folder))
		}
		commands = append(commands, append(install, npmRange(requirement)...))
	}
	return commands, nil
}

var exactVersion = regexp.MustCompile(`^=?v?\d+\.\d+\.\d+[^\s|]*$`)

// npmRange keeps a range as wide as it is. npm would always write ^.
func npmRange(requirement string) []string {
	switch {
	case exactVersion.MatchString(requirement):
		return []string{"--save-exact"}
	case strings.HasPrefix(requirement, "~"):
		return []string{"--save-prefix=~"}
	}
	return nil
}

// npmLockfile is the part of an npm lockfile that says who uses which version.
type npmLockfile struct {
	// Packages has a folder for everything: "" for the project, "packages/web"
	// for a workspace and "node_modules/ui" for an installed package.
	Packages map[string]struct {
		Version    string
		Workspaces any
	}
	// Dependencies is the only list before npm 7.
	Dependencies map[string]struct{ Version string }
}

// manifests lists the folders of the project and its workspaces.
func (l npmLockfile) manifests() []string {
	folders := []string{""}
	if l.Packages[""].Workspaces == nil {
		return folders // npm cannot change the other folders, they are only linked
	}
	for _, folder := range slices.Sorted(maps.Keys(l.Packages)) {
		if folder != "" && !strings.Contains("/"+folder, "/node_modules/") {
			folders = append(folders, folder)
		}
	}
	return folders
}

// version returns the version of a package that a folder gets, which is the
// nearest one above it.
func (l npmLockfile) version(folder, name string) string {
	for {
		if used, found := l.Packages[path.Join(folder, "node_modules", name)]; found {
			return used.Version
		}
		above := path.Dir(folder)
		if above == folder {
			return l.Dependencies[name].Version
		}
		folder = above
	}
}

// npmManifest is the part of a package.json that says what it asks for.
type npmManifest struct {
	Name                                                string
	Dependencies, DevDependencies, OptionalDependencies map[string]string
}

func (m npmManifest) requirement(name string) (string, bool) {
	for _, group := range []map[string]string{m.Dependencies, m.DevDependencies, m.OptionalDependencies} {
		if requirement, ok := group[name]; ok {
			return requirement, true
		}
	}
	return "", false
}
