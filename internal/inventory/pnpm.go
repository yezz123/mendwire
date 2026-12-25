package inventory

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/goccy/go-yaml"

	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/version"
)

var (
	// pnpmKey matches name@1.0.0, as keys are since version 9, /name@1.0.0(peer)
	// in 6 and /name/1.0.0_peer before that. The older ones name the host of any
	// other registry first. An address does not match, because it is no name: it
	// can be private, and hold a password.
	pnpmKey = regexp.MustCompile(`^/?(?:[^@:/]+/)??((?:@[^@:/]+/)?[^@:/]+)[@/](\d+\.\d+\.\d+(?:[-+][\w.+-]*?)?)(?:[(_].*)?$`)
	// pnpmAddress matches name@https://example.com/name.tgz, as the key is since
	// version 9 for a package that is in no registry.
	pnpmAddress = regexp.MustCompile(`^((?:@[^@:/]+/)?[^@:/]+)@([a-z][\w+.-]*):`)
	// pnpmPeers matches a version with its peers, 1.0.0(peer@2.0.0) or
	// 1.0.0_peer@2.0.0.
	pnpmPeers = regexp.MustCompile(`^(\d[^(_]*)[(_].*$`)
)

type pnpmLock struct {
	// Alone is the project of a lockfile before version 9 that has no workspace.
	Alone    pnpmProject          `yaml:",inline"`
	Packages map[string]pnpmEntry `yaml:"packages"`
	// Importers are the projects in the workspace.
	Importers map[string]pnpmProject `yaml:"importers"`
	// Snapshots hold the dependencies of each package since version 9.
	Snapshots map[string]struct {
		Dependencies map[string]string `yaml:"dependencies"`
		Optional     map[string]string `yaml:"optionalDependencies"`
	} `yaml:"snapshots"`
}

type pnpmEntry struct {
	// Version is written when the key has none, because it is an address. Before
	// version 9, there is also the Name.
	Name       string `yaml:"name"`
	Version    string `yaml:"version"`
	Resolution struct {
		Tarball   string `yaml:"tarball"`
		Directory string `yaml:"directory"`
	} `yaml:"resolution"`
	// Dev is written before version 9. It is missing for a package that is needed
	// both ways.
	Dev *bool `yaml:"dev"`
}

// release returns the name and the version of what pnpm installs for an entry.
func (e pnpmEntry) release(key string) (name, value string) {
	name, value = e.Name, e.Version
	if match := pnpmKey.FindStringSubmatch(key); match != nil {
		name, value = match[1], match[2]
	} else if match := pnpmAddress.FindStringSubmatch(key); match != nil && match[2] != "runtime" {
		name = match[1] // but not for Node.js itself, which is no package
	}
	return downloaded(e.Resolution.Tarball, name, value)
}

// pnpmProject is what a package.json asks for.
type pnpmProject struct {
	Dependencies map[string]pnpmDependency `yaml:"dependencies"`
	Optional     map[string]pnpmDependency `yaml:"optionalDependencies"`
	Development  map[string]pnpmDependency `yaml:"devDependencies"`
}

// pnpmDependency is a table since version 6 and only the version before that.
type pnpmDependency struct{ Version string }

// UnmarshalYAML implements yaml.InterfaceUnmarshaler.
func (d *pnpmDependency) UnmarshalYAML(decode func(any) error) error {
	var table struct {
		Version string `yaml:"version"`
	}
	if err := decode(&table); err == nil {
		d.Version = table.Version
		return nil
	}
	return decode(&d.Version)
}

func parsePnpmLock(file string, data []byte) ([]model.Component, error) {
	locks, err := pnpmLocks(data)
	if err != nil {
		return nil, err
	}
	var components []model.Component
	for _, lock := range locks {
		scopes := lock.scopes()
		for key, entry := range lock.Packages {
			if entry.Resolution.Directory != "" {
				continue // part of the project itself
			}
			name, value := entry.release(key)
			if component, ok := pkg(model.EcosystemNPM, name, value, file, 0); ok {
				component.Scope = scopes[key]
				if entry.Dev != nil {
					component.Scope = scopeOf(*entry.Dev)
				}
				components = append(components, component)
			}
		}
	}
	return components, nil
}

// PnpmDirect lists the versions of a package that the projects of a pnpm
// lockfile ask for themselves, lowest first. Other packages can bring more along.
// What is no version, such as a link to a folder, is listed as it is, but no
// address, which can hold a password.
func PnpmDirect(data []byte, name string) []string {
	locks, err := pnpmLocks(data)
	if err != nil {
		return nil // the scan reports it
	}
	var versions []string
	for _, lock := range locks {
		for _, project := range slices.Concat(slices.Collect(maps.Values(lock.Importers)), []pnpmProject{lock.Alone}) {
			for _, group := range []map[string]pnpmDependency{project.Dependencies, project.Optional, project.Development} {
				if dependency, named := group[name]; named {
					versions = append(versions, lock.version(name, dependency.Version))
				}
			}
		}
	}
	slices.SortFunc(versions, func(a, b string) int { return cmp.Or(version.Compare(a, b), strings.Compare(a, b)) })
	return slices.Compact(versions)
}

// version returns the version of the package that a project gets when it asks
// for a value.
func (l pnpmLock) version(name, value string) string {
	for _, key := range []string{name + "@" + value, value} {
		key, _, _ = strings.Cut(key, "(") // the peers behind it
		if found, release := l.Packages[key].release(key); found == name && release != "" {
			return release
		}
	}
	if strings.Contains(value, "://") {
		return "an address"
	}
	return pnpmPeers.ReplaceAllString(value, "$1")
}

// pnpmLocks reads every YAML document of the file. Newer versions write two:
// first what pnpm itself needs, then the project. Each document gets its own
// scopes, so nothing tells how pnpm's packages are used.
//
// The file is split here and each document is decoded on its own, because the
// decoder stops at an empty document and so hides the ones after it.
func pnpmLocks(data []byte) ([]pnpmLock, error) {
	var locks []pnpmLock
	for _, document := range yamlDocuments(data) {
		parsed, err := ParseYAML(document)
		if err != nil {
			return nil, err
		}
		// One part is one document. Anything else means that the parser found a
		// border that the split did not, and it may have dropped what follows.
		if len(parsed.Docs) != 1 || parsed.Docs[0].Body == nil {
			return nil, errors.New("invalid YAML: a part of the file is not one document")
		}
		var lock pnpmLock
		if err := yaml.NodeToValue(parsed.Docs[0].Body, &lock); err != nil {
			return nil, fmt.Errorf("invalid YAML: %w", err)
		}
		locks = append(locks, lock)
	}
	return locks, nil
}

// yamlDocuments splits a YAML stream at its document markers and returns the
// parts that hold a document. A marker starts a line: "---" begins a document
// and stays with it, since content such as a tag may follow on its line, and
// "..." ends one. Content inside a document is never at the start of a line
// with a marker, so a block scalar cannot hide one.
//
// A part with only blank lines and comments holds no document. Neither does
// one with only directives such as %YAML, when the "---" of their document
// follows.
func yamlDocuments(data []byte) [][]byte {
	var documents [][]byte
	start, content, directives := 0, false, false
	flush := func(end int, header bool) {
		if content || directives && !header {
			documents = append(documents, data[start:end])
		}
		start, content, directives = end, false, false
	}
	for at := 0; at < len(data); {
		end := at + yamlLine(data[at:])
		line := data[at:end]
		directive := line[0] == '%'
		switch {
		case yamlHeader(line):
			flush(at, true)
			line = line[3:]
		case bytes.HasPrefix(line, []byte("...")):
			// The decoder ends a document here whatever follows the dots, so
			// the rest of the line goes to the next part: only a comment
			// there is valid.
			flush(at, false)
			start = at + 3
			line = line[3:]
		}
		switch text := bytes.Trim(line, " \t\r\n"); {
		case len(text) == 0 || text[0] == '#':
		case directive:
			directives = true
		default:
			content = true
		}
		at = end
	}
	flush(len(data), false)
	return documents
}

// yamlHeader tells whether a line starts a document: "---" alone or followed
// by white space.
func yamlHeader(line []byte) bool {
	return bytes.HasPrefix(line, []byte("---")) && (len(line) == 3 || bytes.IndexByte([]byte(" \t\r\n"), line[3]) >= 0)
}

// yamlLine returns the length of the first line with its line break, which is
// "\n", "\r\n" or "\r".
func yamlLine(data []byte) int {
	at := bytes.IndexAny(data, "\r\n")
	switch {
	case at < 0:
		return len(data)
	case data[at] == '\r' && at+1 < len(data) && data[at+1] == '\n':
		return at + 2
	}
	return at + 1
}

// scopes returns the scope of each package by its key, or nothing when the file
// does not have every dependency.
func (l pnpmLock) scopes() map[string]model.Scope {
	runtime, development, complete := l.direct()
	if !complete {
		return nil
	}
	scopes := map[string]model.Scope{}
	for key, scope := range (graph[string]{l.needs}).scopes(runtime, development) {
		key, _, _ = strings.Cut(key, "(")         // the peers behind it
		if earlier, known := scopes[key]; known { // one package can have several snapshots
			scope = wider(earlier, scope)
		}
		scopes[key] = scope
	}
	return scopes
}

// direct returns the snapshots of the packages that the projects in the
// workspace ask for, and whether the file has all of them.
func (l pnpmLock) direct() (runtime, development []string, all bool) {
	all = true
	add := func(keys *[]string, dependencies map[string]pnpmDependency) {
		for name, dependency := range dependencies {
			all = l.follow(keys, name, dependency.Version) && all
		}
	}
	for _, importer := range l.Importers {
		add(&runtime, importer.Dependencies)
		add(&runtime, importer.Optional)
		add(&development, importer.Development)
	}
	return runtime, development, all
}

// needs returns the snapshots of the packages that one needs, and whether the
// file has all of them.
func (l pnpmLock) needs(key string) (keys []string, all bool) {
	all = true
	entry := l.Snapshots[key]
	for _, dependencies := range []map[string]string{entry.Dependencies, entry.Optional} {
		for name, value := range dependencies {
			all = l.follow(&keys, name, value) && all
		}
	}
	return keys, all
}

// follow adds the snapshot of a dependency to the keys. It reports whether the
// file has it. An alias names the real package in its version.
func (l pnpmLock) follow(keys *[]string, name, value string) bool {
	for _, key := range []string{name + "@" + value, value} {
		if _, known := l.Snapshots[key]; known {
			*keys = append(*keys, key)
			return true
		}
	}
	return strings.HasPrefix(value, "link:") // another project of the workspace
}
