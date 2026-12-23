package inventory

import (
	"errors"
	"fmt"
	"path"
	"regexp"
	"strings"

	"github.com/yezz123/mendwire/internal/model"
)

var (
	yarnVersion    = regexp.MustCompile(`^  version:?\s+"?([^"\s]+)"?\s*$`)
	yarnResolution = regexp.MustCompile(`^  resolution:\s+"(.+)@(npm|workspace):([^"]+)"\s*$`)
)

// yarnEntry is one block of yarn.lock.
type yarnEntry struct {
	// specifiers are the "name@range" requests that the entry answers.
	specifiers []string
	// component is the index of the entry's component, or -1 without one.
	component int
	// workspace is the directory of a workspace member, which only later
	// versions of Yarn list.
	workspace string
	// dependencies are the "name@range" requests of the entry itself.
	dependencies []string
	// optional are the requests that Yarn may leave out of the lockfile.
	optional []string
	// peers are the names of the packages that whoever uses the entry brings
	// along. Only later versions of Yarn list them.
	peers []string
}

// yarnLock returns a parser that takes the scopes from the package.json files
// of the project.
func yarnLock(files packageFiles) parser {
	return func(file string, data []byte) ([]model.Component, error) {
		components, entries, err := readYarnLock(file, data)
		if err != nil {
			return nil, err
		}
		if members, ok := yarnMembers(path.Dir(file), entries, files); ok {
			scopes := yarnScopes(entries, members)
			for i, entry := range entries {
				if entry.component >= 0 {
					components[entry.component].Scope = scopes[i]
				}
			}
		}
		return components, nil
	}
}

// readYarnLock reads both the classic format and the YAML of later versions,
// which share the same shape line by line. A line outside an entry that is
// not understood is an error: reading on would attach the fields that follow
// to the wrong entry, and a package would be missing without a word.
func readYarnLock(file string, data []byte) ([]model.Component, []yarnEntry, error) {
	var components []model.Component
	var entries []yarnEntry
	var name string
	block := "" // the field whose indented lines are being read
	// explicit is the key of a `? key` line, which YAML asks for when a key
	// is longer than 1024 characters. A line with only ":" has to follow.
	explicit, waiting := "", false
	for number, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSuffix(line, "\r")
		header := ""
		switch {
		case waiting:
			if strings.TrimRight(line, " \t") != ":" {
				return nil, nil, fmt.Errorf("line %d: not a yarn.lock line we understand: a key that starts with \"?\" needs a line with only \":\" after it", number+1)
			}
			header, waiting = explicit, false
		case line == "" || line[0] == '#':
			continue
		case line[0] == ' ':
		case strings.HasPrefix(line, "? "):
			explicit, waiting = strings.TrimRight(line[2:], " \t"), true
			continue
		default:
			key, found := strings.CutSuffix(strings.TrimRight(line, " \t"), ":")
			if !found {
				return nil, nil, fmt.Errorf("line %d: not a yarn.lock line we understand", number+1)
			}
			header = key
		}
		switch {
		case header != "":
			specifiers, ok := yarnSpecifiers(header)
			if !ok {
				return nil, nil, fmt.Errorf("line %d: not a yarn.lock line we understand", number+1)
			}
			name = yarnPackageName(header)
			entries = append(entries, yarnEntry{specifiers: specifiers, component: -1})
			block = ""
		case line[0] != ' ': // a ":" without a key, or a "?" without one
			return nil, nil, fmt.Errorf("line %d: not a yarn.lock line we understand", number+1)
		case len(entries) == 0:
		case !strings.HasPrefix(line, "   "): // a field of the entry
			entry := &entries[len(entries)-1]
			block = strings.TrimSuffix(strings.TrimSpace(line), ":")
			if match := yarnVersion.FindStringSubmatch(line); match != nil && entry.component < 0 {
				if component, ok := pkg(model.EcosystemNPM, name, match[1], file, number+1); ok {
					entry.component = len(components)
					components = append(components, component)
				}
			} else if match := yarnResolution.FindStringSubmatch(line); match != nil {
				if match[2] == "workspace" {
					entry.workspace = match[3]
					if entry.component >= 0 { // a request for a release that a member answers
						components, entry.component = components[:entry.component], -1
					}
				} else if entry.component >= 0 {
					components[entry.component].Name = match[1] // resolves aliases
				}
			}
		case strings.HasPrefix(line, "     "): // deeper than a dependency
		case block == "dependencies" || block == "optionalDependencies" || block == "peerDependencies":
			// Lines are `name "^1.0.0"` in the classic format and
			// `name: "npm:^1.0.0"` later.
			dependency, value, _ := strings.Cut(strings.TrimSpace(line), " ")
			dependency = strings.Trim(strings.TrimSuffix(dependency, ":"), `"`)
			request := dependency + "@" + strings.Trim(value, `" `)
			entry := &entries[len(entries)-1]
			switch block {
			case "dependencies":
				entry.dependencies = append(entry.dependencies, request)
			case "optionalDependencies":
				entry.optional = append(entry.optional, request)
			default:
				entry.peers = append(entry.peers, dependency)
			}
		}
	}
	if waiting {
		return nil, nil, errors.New("not a yarn.lock we understand: it ends after a key that starts with \"?\"")
	}
	return components, entries, nil
}

// yarnSpecifiers splits the key of an entry, such as
// `"@babel/core@^7.0.0", "@babel/core@^7.1.0"`, into its "name@range"
// requests. It reports false for a key that is not made of them. Later
// versions of Yarn start the file with "__metadata".
func yarnSpecifiers(key string) ([]string, bool) {
	if strings.HasPrefix(key, "?") || strings.HasPrefix(key, ":") || strings.HasPrefix(key, "\t") {
		return nil, false
	}
	var specifiers []string
	for specifier := range strings.SplitSeq(key, ",") {
		specifier = strings.Trim(specifier, `" `)
		if name, _, found := cutSpecifier(specifier); (!found || name == "") && specifier != "__metadata" {
			return nil, false
		}
		specifiers = append(specifiers, specifier)
	}
	return specifiers, true
}

// yarnPackageName reads the package from the key of an entry.
func yarnPackageName(header string) string {
	first, _, _ := strings.Cut(header, ",")
	first = strings.Trim(first, `" `)
	name, specifier, found := cutSpecifier(first)
	if !found || strings.HasPrefix(specifier, "workspace:") {
		return ""
	}
	if alias, ok := strings.CutPrefix(specifier, "npm:"); ok {
		if target, _, found := strings.CutLast(alias, "@"); found && target != "" {
			return target
		}
	}
	return name
}

// cutSpecifier splits "name@range". A scope's own "@" is part of the name.
func cutSpecifier(specifier string) (name, value string, found bool) {
	separator := strings.Index(specifier[min(1, len(specifier)):], "@") + 1
	if separator <= 0 {
		return specifier, "", false
	}
	return specifier[:separator], specifier[separator+1:], true
}
