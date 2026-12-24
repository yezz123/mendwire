package inventory

import (
	"debug/buildinfo"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"regexp"
	"strings"

	"github.com/yezz123/mendwire/internal/model"
)

// virtualDirectories hold no installed software.
var virtualDirectories = map[string]bool{"proc": true, "sys": true, "dev": true}

// RootFS reads what is installed in a container filesystem: distribution
// packages, runtimes, Python and Node.js packages, and Go binaries.
//
// When dir is "/" it also reads the version variables that official images set,
// so a check that runs inside a build sees runtimes that leave no other trace.
func RootFS(dir string) (Result, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return Result{}, fmt.Errorf("open filesystem: %w", err)
	}
	defer root.Close()

	var result Result
	result.readPackageDatabases(root)
	self := ownPath(dir)
	unreadable := 0
	err = fs.WalkDir(root.FS(), ".", func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			unreadable++
			return skipUnreadable(entry)
		}
		if entry.IsDir() {
			if virtualDirectories[name] {
				return fs.SkipDir
			}
			return nil
		}
		if entry.Type().IsRegular() && name != self {
			if err := result.readInstalled(root, name, entry); err != nil {
				result.problem(name, err)
			}
		}
		return nil
	})
	if err != nil {
		return Result{}, fmt.Errorf("walk filesystem: %w", err)
	}
	if unreadable > 0 {
		result.Problems = append(result.Problems, fmt.Sprintf(
			"%d paths could not be read; run the check as root to include them", unreadable))
	}
	if dir == "/" {
		result.readEnvironment()
	}
	result.finish()
	return result, nil
}

// ownPath returns the running program relative to dir, so that a check inside
// an image does not report on itself.
func ownPath(dir string) string {
	executable, err := os.Executable()
	if err != nil {
		return ""
	}
	relative, found := strings.CutPrefix(executable, strings.TrimSuffix(dir, "/")+"/")
	if !found {
		return ""
	}
	return relative
}

func (r *Result) readEnvironment() {
	known := map[string]bool{}
	for _, component := range r.Components {
		known[component.Name] = known[component.Name] || component.Kind == model.KindRuntime
	}
	for name, runtimeName := range versionVariables {
		value := os.Getenv(name)
		if !known[runtimeName] && tagVersion.MatchString(value) {
			r.Components = append(r.Components, runtime(runtimeName, value, "$"+name, 0, 3))
		}
	}
}

// installedFiles recognise installed software by one file of it. Of several rows
// that match, the first counts.
var installedFiles = []struct {
	name *regexp.Regexp
	read func(name string, data []byte) (model.Component, bool)
}{
	{regexp.MustCompile(`(^|/)node_modules/((@[^/]+/)?[^/@.][^/]*)/package\.json$`), installedNodeModule},
	{regexp.MustCompile(`\.dist-info/METADATA$`), installedPythonPackage},
	{regexp.MustCompile(`(^|/)include/node/node_version\.h$`), installedNode},
	{regexp.MustCompile(`(^|/)include/python3[^/]*/patchlevel\.h$`), installedRuntime("python", `#define PY_VERSION\s+"([^"+]+)\+?"`)},
	{regexp.MustCompile(`(^|/)include/php/main/php_version\.h$`), installedRuntime("php", `#define PHP_VERSION "(\d[^"]*)"`)},
	{regexp.MustCompile(`(^|/)release$`), installedRuntime("java", `(?m)^JAVA_VERSION="(\d[^"]*)"`)},
}

func installedNodeModule(name string, data []byte) (model.Component, bool) {
	var manifest struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	}
	if decodeJSON(data, &manifest) != nil { // test fixtures are often not valid
		return model.Component{}, false
	}
	return pkg(model.EcosystemNPM, manifest.Name, manifest.Version, name, 0)
}

func installedPythonPackage(name string, data []byte) (model.Component, bool) {
	fields := headerFields(data)
	return pkg(model.EcosystemPyPI, normalizePython(fields["Name"]), fields["Version"], name, 0)
}

var nodeNumber = regexp.MustCompile(`#define NODE_(MAJOR|MINOR|PATCH)_VERSION (\d+)`)

func installedNode(name string, data []byte) (model.Component, bool) {
	var parts []string
	for _, number := range nodeNumber.FindAllSubmatch(data, -1) {
		parts = append(parts, string(number[2]))
	}
	return runtime("node", strings.Join(parts, "."), name, 0, 3), len(parts) == 3
}

// installedRuntime returns a reader for a file that has the version where the
// pattern has its group.
func installedRuntime(runtimeName, pattern string) func(string, []byte) (model.Component, bool) {
	number := regexp.MustCompile(pattern)
	return func(name string, data []byte) (model.Component, bool) {
		match := number.FindSubmatch(data)
		if match == nil {
			return model.Component{}, false
		}
		return runtime(runtimeName, string(match[1]), name, 0, 1), true // Java 17 is exact here
	}
}

// readInstalled recognises one installed file. Files that merely look
// interesting are skipped without an error.
func (r *Result) readInstalled(root *os.Root, name string, entry fs.DirEntry) error {
	for _, kind := range installedFiles {
		if !kind.name.MatchString(name) {
			continue
		}
		data, err := readFile(root, name)
		if err != nil {
			return err
		}
		if component, ok := kind.read(name, data); ok {
			r.Components = append(r.Components, component)
			r.Files = append(r.Files, name)
		}
		return nil
	}
	info, err := entry.Info()
	if err != nil || info.Mode().Perm()&0o111 == 0 {
		return err
	}
	return r.readBinary(root, name)
}

var nodeInBinary = regexp.MustCompile(`node-v(\d+\.\d+\.\d+)-headers\.tar\.gz`)

// readBinary looks for the module list Go embeds in its binaries, and for the
// release Node.js was built from.
func (r *Result) readBinary(root *os.Root, name string) error {
	file, err := root.Open(name)
	if err != nil {
		return err
	}
	defer file.Close()

	if path.Base(name) == "node" {
		value, err := findInStream(file, nodeInBinary, 128)
		if err != nil {
			return err
		}
		if value != "" {
			r.Components = append(r.Components, runtime("node", value, name, 0, 3))
			r.Files = append(r.Files, name)
		}
		return nil
	}

	info, err := buildinfo.Read(file)
	if err != nil {
		return nil // not a Go binary
	}
	value, _, _ := strings.Cut(strings.TrimPrefix(info.GoVersion, "go"), " ")
	r.Components = append(r.Components, runtime("go", value, name, 0, 1)) // so is Go 1.20
	r.Files = append(r.Files, name)
	for _, module := range info.Deps {
		if module.Replace != nil {
			module = module.Replace
		}
		if component, ok := pkg(model.EcosystemGo, module.Path, module.Version, name, 0); ok {
			r.Components = append(r.Components, component)
		}
	}
	return nil
}

// findInStream returns the first submatch in a stream without loading it all.
// overlap must be at least as long as the longest possible match.
func findInStream(reader io.Reader, pattern *regexp.Regexp, overlap int) (string, error) {
	buffer := make([]byte, 1<<20)
	kept := 0
	for {
		n, err := reader.Read(buffer[kept:])
		window := buffer[:kept+n]
		if match := pattern.FindSubmatch(window); match != nil {
			return string(match[1]), nil
		}
		if errors.Is(err, io.EOF) {
			return "", nil
		}
		if err != nil {
			return "", err
		}
		kept = copy(buffer, window[max(0, len(window)-overlap):])
	}
}
