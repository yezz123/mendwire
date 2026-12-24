package inventory

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"regexp"
	"strings"

	"github.com/yezz123/mendwire/internal/model"
)

// readPackageDatabases reads the distribution's own list of packages.
func (r *Result) readPackageDatabases(root *os.Root) {
	release := osRelease(root)
	for _, name := range []string{"lib/apk/db/installed", "usr/lib/apk/db/installed"} {
		if data, err := readFile(root, name); err == nil {
			r.addDistribution(name, release, parseApk(name, data))
			break // the two paths are the same file on a merged /usr
		} else if !errors.Is(err, fs.ErrNotExist) {
			r.problem(name, err)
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
			r.problem(name, err)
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
