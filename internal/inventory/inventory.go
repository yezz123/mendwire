// Package inventory lists what a project uses. Project reads the files a
// repository declares its dependencies in, and RootFS reads what is actually
// installed in a container filesystem.
package inventory

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode/utf16"

	"github.com/yezz123/mendwire/internal/glob"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/version"
)

const maxFileSize = 64 << 20

// Result is what a scan of the filesystem found.
type Result struct {
	Components []model.Component
	// Files lists every file that was understood.
	Files []string
	// Problems lists what could not be read. A result with problems is
	// incomplete and must not be reported as clean.
	Problems []string
	Notices  []model.Notice
}

// Options says how to read a project.
type Options struct {
	// Exclude leaves out paths that match a pattern.
	Exclude []string
	// Production names groups of development packages that run in production
	// all the same: dependency groups in uv.lock, or "devDependencies".
	Production []string
}

// parser reads the components declared in one file.
type parser func(name string, data []byte) ([]model.Component, error)

// groupParsers read files that tell development packages apart. They count the
// production groups as part of the project.
var groupParsers = map[string]func(name string, data []byte, production []string) ([]model.Component, error){
	"package-lock.json":   parsePackageLock,
	"npm-shrinkwrap.json": parsePackageLock,
	"pnpm-lock.yaml":      parsePnpmLock,
	"bun.lock":            parseBunLock,
	"uv.lock":             parseUvLock,
}

var parsersByName = map[string]parser{
	"yarn.lock":       parseYarnLock,
	"poetry.lock":     parsePoetryLock,
	"pdm.lock":        parsePoetryLock,
	"Pipfile.lock":    parsePipfileLock,
	"go.mod":          parseGoMod,
	"Cargo.lock":      parseCargoLock,
	"Gemfile.lock":    parseGemfileLock,
	"composer.lock":   parseComposerLock,
	".nvmrc":          versionFile("node"),
	".node-version":   versionFile("node"),
	".python-version": versionFile("python"),
	".ruby-version":   versionFile("ruby"),
	".php-version":    versionFile("php"),
	".java-version":   versionFile("java"),
	".go-version":     versionFile("go"),
	".tool-versions":  parseToolVersions,
}

var (
	// requirementsPath matches a whole path, because a file in a folder named
	// requirements can have any name.
	requirementsPath = regexp.MustCompile(`(?i)(^|/)((requirements|constraints)([-_.][^/]*)?|[^/]+[-_.](requirements|constraints)|requirements/.+)\.txt$`)
	dockerfileName   = regexp.MustCompile(`(?i)^((docker|container)file([-_.].+)?|.+[-_.](docker|container)file)$`)
	composeName      = regexp.MustCompile(`^(docker-)?compose([-_.].*)?\.ya?ml$`)
)

// RequirementsFile reports whether a path names a list of requirements for pip.
func RequirementsFile(file string) bool { return requirementsPath.MatchString(file) }

func parserFor(file string, production []string) parser {
	name := path.Base(file)
	if grouped, ok := groupParsers[name]; ok {
		return func(name string, data []byte) ([]model.Component, error) { return grouped(name, data, production) }
	}
	if known, ok := parsersByName[name]; ok {
		return known
	}
	switch {
	case strings.HasSuffix(name, ".dockerignore"):
		return nil
	case RequirementsFile(file):
		return parseRequirements
	case dockerfileName.MatchString(name):
		return parseDockerfile
	case composeName.MatchString(name):
		return parseCompose
	}
	return nil
}

// skippedDirectories hold installed or generated files, not declarations.
var skippedDirectories = map[string]bool{
	".git": true, "node_modules": true, "vendor": true, ".venv": true, "venv": true,
	"__pycache__": true, ".tox": true, ".nox": true, ".next": true, "target": true,
}

// lockfiles maps a manifest to the lockfiles that pin its dependencies.
var lockfiles = map[string][]string{
	"package.json":  {"package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock"},
	"composer.json": {"composer.lock"},
	"Gemfile":       {"Gemfile.lock"},
	"Cargo.toml":    {"Cargo.lock"},
	"Pipfile":       {"Pipfile.lock"},
}

// Project reads the dependency files of the repository in dir.
func Project(dir string, options Options) (Result, error) {
	root, err := os.OpenRoot(dir) // keeps symlinks from leading outside dir
	if err != nil {
		return Result{}, fmt.Errorf("open project: %w", err)
	}
	defer root.Close()

	var result Result
	var manifests []string
	present := map[string]bool{}
	err = fs.WalkDir(root.FS(), ".", func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			result.Problems = append(result.Problems, fmt.Sprintf("%s: %v", name, plainError(err)))
			return skipUnreadable(entry)
		}
		if name != "." && glob.MatchAny(options.Exclude, name) {
			return skipUnreadable(entry)
		}
		if entry.IsDir() {
			if skippedDirectories[entry.Name()] {
				return fs.SkipDir
			}
			return nil
		}
		if !entry.Type().IsRegular() {
			return nil
		}
		present[name] = true
		if _, ok := lockfiles[entry.Name()]; ok {
			manifests = append(manifests, name)
		}
		parse := parserFor(name, options.Production)
		if entry.Name() == "yarn.lock" { // its scopes are in the package.json files around it
			parse = yarnLock(packageFilesIn(root, options.Exclude), options.Production)
		}
		if parse != nil {
			result.read(root, name, parse)
		}
		return nil
	})
	if err != nil {
		return Result{}, fmt.Errorf("walk project: %w", err)
	}
	for _, manifest := range manifests {
		if !hasLockfile(manifest, present) {
			result.Notices = append(result.Notices, model.Notice{
				Title:  "Dependencies are not locked",
				Detail: fmt.Sprintf("%s has no lockfile, so its dependencies were not checked.", manifest),
				Path:   manifest,
			})
		}
	}
	result.finish()
	return result, nil
}

// read parses one file, turning a failure into a problem.
func (r *Result) read(root *os.Root, name string, parse parser) {
	data, err := readFile(root, name)
	if err == nil {
		var components []model.Component
		if components, err = parse(name, data); err == nil {
			r.Files = append(r.Files, name)
			r.Components = append(r.Components, components...)
			return
		}
	}
	r.Problems = append(r.Problems, fmt.Sprintf("%s: %v", name, plainError(err)))
}

// finish sorts and deduplicates the components and reports unpinned ones.
func (r *Result) finish() {
	slices.SortFunc(r.Components, model.CompareComponents)
	var kept []model.Component
	for _, component := range r.Components {
		if last := len(kept) - 1; last >= 0 && samePlace(kept[last], component) {
			kept[last].Scope = wider(kept[last].Scope, component.Scope)
			continue
		}
		kept = append(kept, component)
	}
	r.Components = kept
	unpinned := map[string]int{}
	for _, component := range r.Components {
		if component.Floating && path.Base(component.Path) != "go.mod" { // the go line there is only a minimum
			unpinned[component.Path]++
		}
	}
	for _, name := range slices.Sorted(mapsKeys(unpinned)) {
		r.Notices = append(r.Notices, model.Notice{
			Title:  "Some dependencies are not pinned",
			Detail: fmt.Sprintf("%s leaves %d without an exact version, so they were not checked.", name, unpinned[name]),
			Path:   name,
		})
	}
	slices.Sort(r.Problems)
}

// samePlace reports whether two entries are one place to update. A lockfile may
// name a version on many lines, and its package manager changes them together.
// In every other file, each line is changed on its own.
func samePlace(a, b model.Component) bool {
	return a.Key() == b.Key() && a.Path == b.Path && (a.Line == b.Line || strings.HasSuffix(a.Path, ".lock"))
}

func hasLockfile(manifest string, present map[string]bool) bool {
	names := lockfiles[path.Base(manifest)]
	for dir := path.Dir(manifest); ; dir = path.Dir(dir) {
		for _, name := range names {
			if present[path.Join(dir, name)] {
				return true
			}
		}
		if dir == "." { // workspaces keep one lockfile at the top
			return false
		}
	}
}

func readFile(root *os.Root, name string) ([]byte, error) {
	file, err := root.Open(name)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxFileSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxFileSize {
		return nil, fmt.Errorf("larger than %d bytes", maxFileSize)
	}
	return plainText(data), nil
}

// plainText drops a byte order mark, which would hide the first line from the
// parsers, and turns UTF-16 into UTF-8. "pip freeze >" writes UTF-16 in
// Windows PowerShell.
func plainText(data []byte) []byte {
	var order binary.ByteOrder
	switch {
	case bytes.HasPrefix(data, []byte{0xff, 0xfe}):
		order = binary.LittleEndian
	case bytes.HasPrefix(data, []byte{0xfe, 0xff}):
		order = binary.BigEndian
	default:
		return bytes.TrimPrefix(data, []byte("\ufeff"))
	}
	units := make([]uint16, len(data)/2-1)
	for i := range units {
		units[i] = order.Uint16(data[2*i+2:])
	}
	return []byte(string(utf16.Decode(units)))
}

// plainError drops the operation and path that os errors repeat.
func plainError(err error) error {
	if pathError, ok := errors.AsType[*fs.PathError](err); ok {
		return pathError.Err
	}
	return err
}

func skipUnreadable(entry fs.DirEntry) error {
	if entry != nil && entry.IsDir() {
		return fs.SkipDir
	}
	return nil
}

func mapsKeys[V any](values map[string]V) func(func(string) bool) {
	return func(yield func(string) bool) {
		for key := range values {
			if !yield(key) {
				return
			}
		}
	}
}

// pkg builds a package component, or reports false for versions that do not
// name a release, such as Git URLs and workspace links.
func pkg(ecosystem, name, value, file string, line int) (model.Component, bool) {
	value = strings.TrimPrefix(strings.TrimSpace(value), "v")
	if name == "" || value == "" || value[0] < '0' || value[0] > '9' {
		return model.Component{}, false
	}
	return model.Component{
		Kind: model.KindPackage, Ecosystem: ecosystem, Name: name, Version: value, Path: file, Line: line,
	}, true
}

// runtime builds a runtime component. A version with fewer release parts than
// the project publishes resolves to its newest release, so it is floating.
func runtime(name, value, file string, line, parts int) model.Component {
	value = strings.TrimPrefix(strings.TrimSpace(value), "v")
	return model.Component{
		Kind: model.KindRuntime, Ecosystem: model.EcosystemRuntime, Name: name, Version: value,
		Path: file, Line: line, Floating: len(version.Release(value)) < parts,
	}
}
