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
	"maps"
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

// No real file comes near these limits.
const (
	maxFileSize = 64 << 20
	maxTextSize = 8 << 20
)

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
	// all the same: a dependency group of uv or Poetry, "devDependencies",
	// "dev-packages" for Pipenv, or "require-dev" for Composer.
	Production []string
}

// parser reads the components declared in one file.
type parser func(name string, data []byte) ([]model.Component, error)

// parsersByName read the files that need nothing but their own text.
var parsersByName = map[string]parser{
	"package-lock.json":   parsePackageLock,
	"npm-shrinkwrap.json": parsePackageLock,
	"pnpm-lock.yaml":      parsePnpmLock,
	"bun.lock":            parseBunLock,
	"Pipfile.lock":        parsePipfileLock,
	"composer.lock":       parseComposerLock,
	"go.mod":              parseGoMod,
	"Cargo.lock":          parseCargoLock,
	"Gemfile.lock":        parseGemfileLock,
	".nvmrc":              versionFile("node"),
	".node-version":       versionFile("node"),
	".python-version":     versionFile("python"),
	".ruby-version":       versionFile("ruby"),
	".php-version":        versionFile("php"),
	".java-version":       versionFile("java"),
	".go-version":         versionFile("go"),
	".tool-versions":      parseToolVersions,
}

var (
	// requirementsPath matches a whole path, because a file in a folder named
	// requirements can have any name.
	requirementsPath = regexp.MustCompile(`(?i)(^|/)(([^/]+[-_.])?(requirements|constraints)[^/]*|requirements/.+)\.txt$`)
	// dockerfileName knows Dockerfile-php8.3, but not dockerfile_test.go, which has
	// an ending of its own.
	dockerfileName = regexp.MustCompile(`(?i)^((docker|container)file(\..+|[-_]([^.]|\.\d)+)?|.+[-_.](docker|container)file)$`)
	composeName    = regexp.MustCompile(`^(docker-)?compose([-_.].*)?\.ya?ml$`)
)

// RequirementsFile reports whether a path names a list of requirements for pip.
func RequirementsFile(file string) bool { return requirementsPath.MatchString(file) }

// parserFor returns the parser for a file of the project in root, or nil when
// the file declares nothing.
func parserFor(file string, root *os.Root, options Options) parser {
	name := path.Base(file)
	if known, ok := parsersByName[name]; ok {
		return known
	}
	switch {
	case name == "yarn.lock": // its scopes are in the package.json files around it
		return yarnLock(packageFilesIn(root, options.Exclude))
	case name == "uv.lock":
		return uvLock(options.Production)
	case name == "poetry.lock", name == "pdm.lock":
		return poetryLock(options.Production)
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

// Declares reports whether a file of a project says what it uses, going by its name.
func Declares(file string, exclude []string) bool {
	return !glob.MatchAny(exclude, file) && parserFor(file, nil, Options{}) != nil // nothing is read
}

// Project reads the dependency files of the repository in dir.
func Project(dir string, options Options) (Result, error) {
	root, err := os.OpenRoot(dir) // keeps symlinks from leading outside dir
	if err != nil {
		return Result{}, fmt.Errorf("open project: %w", err)
	}
	defer root.Close()
	return ProjectIn(root, options)
}

// ProjectIn is Project for a folder that is already open.
func ProjectIn(root *os.Root, options Options) (Result, error) {
	found := project{root: root, options: options, present: map[string]bool{}}
	if err := fs.WalkDir(root.FS(), ".", found.visit); err != nil {
		return Result{}, fmt.Errorf("walk project: %w", err)
	}
	found.includeRequirements()
	found.reportUnlocked()
	found.reportIndirect()
	found.deploy(options.Production)
	found.finish()
	return found.Result, nil
}

// project collects what a walk through a repository finds.
type project struct {
	Result
	root    *os.Root
	options Options
	asking  []string        // files in which people ask for packages
	present map[string]bool // every file, to find the lockfiles for them
}

// visit is called for each file and folder.
func (p *project) visit(name string, entry fs.DirEntry, err error) error {
	switch {
	case err != nil:
		p.problem(name, err)
		return skipUnreadable(entry)
	case name != "." && glob.MatchAny(p.options.Exclude, name):
		return skipUnreadable(entry)
	case !entry.IsDir():
		p.file(name, entry)
	case Installed(p.root.FS(), name):
		return fs.SkipDir
	}
	return nil
}

// file reads a file that declares packages. It does not follow links.
func (p *project) file(name string, entry fs.DirEntry) {
	parse := parserFor(name, p.root, p.options)
	if entry.Type().IsRegular() {
		p.present[name] = true
		if _, ok := manifests[entry.Name()]; ok {
			p.asking = append(p.asking, name)
		}
		if parse != nil {
			p.read(p.root, name, parse)
		}
		return
	}
	if parse != nil {
		p.present[name] = true // somebody locked the packages, although nobody checks them here
		p.Notices = append(p.Notices, model.Notice{
			Title: "A link was not followed", Detail: name + " is no regular file, so it was not checked.", Path: name,
		})
	}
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
	r.problem(name, err)
}

// problem records why a file or folder could not be read.
func (r *Result) problem(name string, err error) {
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
	for _, name := range slices.Sorted(maps.Keys(unpinned)) {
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
// In every other file, each line is changed on its own. Without a name, nobody can
// tell whether two entries are the same package.
func samePlace(a, b model.Component) bool {
	together := a.Name != "" && strings.HasSuffix(a.Path, ".lock")
	return a.Key() == b.Key() && a.Path == b.Path && (a.Line == b.Line || together)
}

// ReadFile returns the text of a project's file as the parsers get it. A file
// that is too large, or a link to a place outside of the folder, is an error.
func ReadFile(folder, name string) ([]byte, error) {
	root, err := os.OpenRoot(folder)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return ReadFileIn(root, name)
}

// ReadFileIn is ReadFile for a folder that is already open.
func ReadFileIn(root *os.Root, name string) ([]byte, error) { return readFile(root, name) }

func readFile(root *os.Root, name string) ([]byte, error) {
	file, err := root.Open(name)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	limit := sizeLimit(name)
	data, err := io.ReadAll(io.LimitReader(file, int64(limit)+1))
	if err != nil {
		return nil, err
	}
	if len(data) > limit {
		return nil, fmt.Errorf("larger than %d MB, the limit for such a file", limit>>20)
	}
	return plainText(data), nil
}

// sizeLimit returns how many bytes a file can have. Only lockfiles get large. In
// a file that people write, every second byte can stand for a package, and each
// of them takes some hundred bytes of memory. YAML is as costly, so that limit
// is also the one for pnpm-lock.yaml.
func sizeLimit(name string) int {
	switch path.Ext(name) {
	case ".lock", ".json":
		return maxFileSize
	}
	return maxTextSize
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

// pkg builds a package component, or reports false for versions that do not
// name a release, such as Git URLs and workspace links. Like npm, it takes
// "=1.0.0" and "v1.0.0" for 1.0.0.
func pkg(ecosystem, name, value, file string, line int) (model.Component, bool) {
	value = strings.TrimLeft(strings.TrimSpace(value), "v= ")
	if name == "" || value == "" || value[0] < '0' || value[0] > '9' {
		return model.Component{}, false
	}
	return model.Component{
		Kind: model.KindPackage, Ecosystem: ecosystem, Name: name, Version: value, Path: file, Line: line,
	}, true
}

// unpinned builds a package without an exact version, so that a notice says that
// it was not checked. Its name can be empty.
func unpinned(ecosystem, name string) model.Component {
	return model.Component{Kind: model.KindPackage, Ecosystem: ecosystem, Name: name, Floating: true}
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
