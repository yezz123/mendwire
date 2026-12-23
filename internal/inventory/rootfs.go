package inventory

import (
	"bufio"
	"bytes"
	"debug/buildinfo"
	"encoding/json"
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
				result.Problems = append(result.Problems, fmt.Sprintf("%s: %v", name, plainError(err)))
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
	var manifest struct{ Name, Version string }
	if json.Unmarshal(data, &manifest) != nil { // test fixtures are often not valid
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
		return runtime(runtimeName, string(match[1]), name, 0, 3), true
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
	r.Components = append(r.Components, runtime("go", value, name, 0, 3))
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

// readPackageDatabases reads the distribution's own list of packages.
func (r *Result) readPackageDatabases(root *os.Root) {
	release := osRelease(root)
	for _, name := range []string{"lib/apk/db/installed", "usr/lib/apk/db/installed"} {
		if data, err := readFile(root, name); err == nil {
			r.addDistribution(name, release, parseApk(name, data))
			break // the two paths are the same file on a merged /usr
		} else if !errors.Is(err, fs.ErrNotExist) {
			r.Problems = append(r.Problems, fmt.Sprintf("%s: %v", name, plainError(err)))
		}
	}

	databases := []string{"var/lib/dpkg/status"}
	if entries, err := fs.ReadDir(root.FS(), "var/lib/dpkg/status.d"); err == nil {
		for _, entry := range entries { // distroless images use one file per package
			if entry.Type().IsRegular() && !strings.HasSuffix(entry.Name(), ".md5sums") {
				databases = append(databases, "var/lib/dpkg/status.d/"+entry.Name())
			}
		}
	}
	for _, name := range databases {
		if data, err := readFile(root, name); err == nil {
			r.addDistribution(name, release, parseDpkg(name, data))
		} else if !errors.Is(err, fs.ErrNotExist) {
			r.Problems = append(r.Problems, fmt.Sprintf("%s: %v", name, plainError(err)))
		}
	}

	for _, name := range []string{"var/lib/rpm", "usr/lib/sysimage/rpm"} {
		if entries, err := fs.ReadDir(root.FS(), name); err == nil && len(entries) > 0 {
			r.Problems = append(r.Problems, name+": RPM packages are not supported, so they were not checked")
			break
		}
	}
}

// addDistribution records a package database, or a problem when OSV has no
// data for the distribution.
func (r *Result) addDistribution(name string, release map[string]string, components []model.Component) {
	if len(components) == 0 {
		return
	}
	ecosystem := distribution(release)
	if ecosystem == "" {
		r.Problems = append(r.Problems, fmt.Sprintf(
			"%s: no advisory data for distribution %q version %q", name, release["ID"], release["VERSION_ID"]))
		return
	}
	for i := range components {
		components[i].Ecosystem = ecosystem
	}
	r.Files = append(r.Files, name)
	r.Components = append(r.Components, components...)
}

// alpineRelease leaves out edge, which calls itself 3.26.0_alpha20260805. There
// is no advisory data for it.
var alpineRelease = regexp.MustCompile(`^(\d+\.\d+)(\.\d+)?(_rc\d+)?$`)

// distribution returns the OSV ecosystem for an os-release file.
func distribution(release map[string]string) string {
	id := release["VERSION_ID"]
	switch release["ID"] {
	case "alpine":
		if match := alpineRelease.FindStringSubmatch(id); match != nil {
			return "Alpine:v" + match[1]
		}
	case "debian":
		if id != "" {
			return "Debian:" + id
		}
	case "ubuntu":
		year, month, found := strings.Cut(id, ".")
		if !found {
			return ""
		}
		if month == "04" && strings.ContainsAny(year[len(year)-1:], "02468") {
			return "Ubuntu:" + id + ":LTS"
		}
		return "Ubuntu:" + id
	case "wolfi":
		return "Wolfi"
	case "chainguard":
		return "Chainguard"
	}
	return ""
}

func osRelease(root *os.Root) map[string]string {
	values := map[string]string{}
	for _, name := range []string{"etc/os-release", "usr/lib/os-release"} {
		data, err := readFile(root, name)
		if err != nil {
			continue
		}
		for line := range strings.SplitSeq(string(data), "\n") {
			if key, value, found := strings.Cut(line, "="); found {
				values[key] = strings.Trim(strings.TrimSpace(value), `"'`)
			}
		}
		break
	}
	return values
}

// osPackage builds a distribution package. Advisories are filed under the
// source package, which may have several binary packages.
func osPackage(name, value, file string) model.Component {
	return model.Component{Kind: model.KindOS, Name: name, Version: value, Path: file}
}

func parseApk(file string, data []byte) []model.Component {
	var components []model.Component
	for record := range strings.SplitSeq(string(data), "\n\n") {
		fields := map[byte]string{}
		for line := range strings.SplitSeq(record, "\n") {
			if len(line) > 2 && line[1] == ':' {
				fields[line[0]] = line[2:]
			}
		}
		name := fields['o'] // the source package
		if name == "" {
			name = fields['P']
		}
		if name != "" && fields['V'] != "" {
			components = append(components, osPackage(name, fields['V'], file))
		}
	}
	return components
}

// debianPackage matches a source package, with a version when it has its own.
var debianPackage = regexp.MustCompile(`^(\S+)(?: \(([^)]+)\))?$`)

func parseDpkg(file string, data []byte) []model.Component {
	var components []model.Component
	for record := range bytes.SplitSeq(data, []byte("\n\n")) {
		fields := headerFields(record)
		name, value := fields["Package"], fields["Version"]
		if status := fields["Status"]; name == "" || value == "" || status != "" && !strings.HasSuffix(status, " installed") {
			continue
		}
		if match := debianPackage.FindStringSubmatch(fields["Source"]); match != nil {
			name = match[1]
			if match[2] != "" {
				value = match[2]
			}
		}
		components = append(components, osPackage(name, value, file))
	}
	return components
}

// headerFields reads "Name: value" lines up to the first blank line, skipping
// continuation lines.
func headerFields(data []byte) map[string]string {
	fields := map[string]string{}
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(nil, maxFileSize)
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" {
			break
		}
		name, value, found := strings.Cut(line, ":")
		if _, seen := fields[name]; found && !seen && line[0] != ' ' && line[0] != '\t' {
			fields[name] = strings.TrimSpace(value)
		}
	}
	return fields
}
