package inventory

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/yezz123/mendwire/internal/glob"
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

// packageFiles reads the package.json files around a yarn.lock, which does
// not say itself what the project needs and what only its development does.
type packageFiles struct {
	// read returns the package.json of a directory.
	read func(dir string) ([]byte, error)
	// list walks the directories below dir.
	list func(dir string) packageList
}

// packageList is what a walk below a directory found.
type packageList struct {
	// directories hold a package.json.
	directories []string
	// unread are the directories that the walk did not look into: excluded
	// paths, folders that are never read, folders that cannot be read, and
	// links, which Yarn follows.
	unread []string
	// failed says that the walk itself did not finish.
	failed bool
}

// packageJSON is the part of package.json that scopes need.
type packageJSON struct {
	Name                 string            `json:"name"`
	Dependencies         map[string]string `json:"dependencies"`
	DevDependencies      map[string]string `json:"devDependencies"`
	OptionalDependencies map[string]string `json:"optionalDependencies"`
	// Resolutions replace what packages ask for, for all of them or for one.
	Resolutions map[string]string `json:"resolutions"`
	// Workspaces is a list of patterns, or an object with the list in "packages".
	Workspaces json.RawMessage `json:"workspaces"`
}

// parseYarnLock reads a yarn.lock on its own, so it cannot tell the scopes.
func parseYarnLock(file string, data []byte) ([]model.Component, error) {
	components, _, err := readYarnLock(file, data)
	return components, err
}

// yarnLock returns a parser that also reads the scopes from the package.json
// files of the project.
func yarnLock(files packageFiles, production []string) parser {
	return func(file string, data []byte) ([]model.Component, error) {
		components, entries, err := readYarnLock(file, data)
		if err != nil {
			return nil, err
		}
		if members, ok := yarnMembers(path.Dir(file), entries, files); ok {
			scopes := yarnScopes(entries, members, production)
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
	text := strings.TrimPrefix(string(data), "\ufeff")
	for number, line := range strings.Split(text, "\n") {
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

// yarnMembers reads the package.json of the project beside the lockfile and
// of each workspace member. It reports false when one of them is missing or
// unreadable, or when a member could have been missed, because then nobody
// knows what the project needs.
func yarnMembers(dir string, entries []yarnEntry, files packageFiles) ([]packageJSON, bool) {
	var directories []string
	later := false
	for _, entry := range entries {
		switch {
		case entry.workspace != "":
			directories = append(directories, path.Join(dir, entry.workspace))
		case slices.ContainsFunc(entry.specifiers, func(specifier string) bool { return strings.Contains(specifier, "@workspace:") }):
			return nil, false // a member whose directory was not understood
		case slices.Contains(entry.specifiers, "__metadata"):
			later = true
		}
	}
	listed := len(directories) > 0
	if later && !listed { // later versions list every member, the project itself too
		return nil, false
	}
	if !listed {
		directories = []string{dir}
	}
	var members []packageJSON
	for i := 0; i < len(directories); i++ {
		data, err := files.read(directories[i])
		var member packageJSON
		if err != nil || json.Unmarshal(data, &member) != nil {
			return nil, false
		}
		members = append(members, member)
		if !listed && i == 0 { // the classic format leaves finding the members to us
			found, ok := yarnWorkspaces(dir, member.Workspaces, files)
			if !ok {
				return nil, false
			}
			directories = append(directories, found...)
		}
	}
	return members, true
}

// yarnPattern is one workspace pattern, split into its path segments.
type yarnPattern struct {
	segments []string
	// literal marks a pattern that starts with "!". Classic Yarn does not
	// take members out with it. It looks for a directory of that name, and
	// finding none is normal.
	literal bool
}

// yarnPatterns reads the workspace patterns of a package.json. It reports
// false for a pattern that classic Yarn understands and this code does not,
// such as braces, brackets and "@(a|b)", and for one that leaves the project.
func yarnPatterns(workspaces json.RawMessage) ([]yarnPattern, bool) {
	var list []string
	var object struct {
		Packages []string `json:"packages"`
	}
	switch {
	case len(workspaces) == 0 || string(workspaces) == "null":
		return nil, true
	case json.Unmarshal(workspaces, &list) == nil:
	case json.Unmarshal(workspaces, &object) == nil:
		list = object.Packages
	default:
		return nil, false
	}
	var patterns []yarnPattern
	for _, text := range list {
		cleaned := path.Clean(text)
		if strings.ContainsAny(text, `{}()[]\`) || cleaned == ".." || strings.HasPrefix(cleaned, "../") || path.IsAbs(cleaned) {
			return nil, false
		}
		pattern := yarnPattern{segments: strings.Split(cleaned, "/"), literal: strings.HasPrefix(text, "!")}
		for _, segment := range pattern.segments {
			// Only "*" and "?" are left, so a segment that is accepted here
			// cannot fail later.
			if _, err := path.Match(segment, ""); err != nil || segment != "**" && strings.Contains(segment, "**") {
				return nil, false
			}
		}
		patterns = append(patterns, pattern)
	}
	return patterns, true
}

// yarnMatch walks a pattern along a path. Whole says that the pattern matches
// the path. Deeper says that it could match something inside the path: the
// path ends before the pattern does, or the pattern ends with "**". "**"
// stands for any number of segments. Yarn does not let "*", "?" and "**"
// match a name that starts with a dot, and hidden says whether they may here.
func yarnMatch(pattern, name []string, hidden bool) (whole, deeper bool) {
	matches := func(segment, name string) bool {
		if !hidden && strings.HasPrefix(name, ".") && !strings.HasPrefix(segment, ".") {
			return false
		}
		matched, err := path.Match(segment, name)
		return err == nil && matched
	}
	// reached[i] says that the pattern so far matches the first i segments.
	reached := make([]bool, len(name)+1)
	reached[0] = true
	for _, segment := range pattern {
		deeper = deeper || reached[len(name)]
		next := make([]bool, len(name)+1)
		for i := range reached {
			switch {
			case !reached[i]:
			case segment == "**":
				next[i] = true
				for j := i; j < len(name) && matches("*", name[j]); j++ {
					next[j+1] = true
				}
			case i < len(name) && matches(segment, name[i]):
				next[i+1] = true
			}
		}
		reached = next
	}
	whole = reached[len(name)]
	return whole, deeper || whole && len(pattern) > 0 && pattern[len(pattern)-1] == "**"
}

// yarnWorkspaces returns the directories that the workspace patterns of a
// package.json match. It reports false when a member could have been missed:
// the dependencies of a missed member would not count as running with the
// project, and what the others only develop with would wrongly count as
// development.
func yarnWorkspaces(dir string, workspaces json.RawMessage, files packageFiles) ([]string, bool) {
	patterns, ok := yarnPatterns(workspaces)
	if !ok || len(patterns) == 0 {
		return nil, ok
	}
	listed := files.list(dir)
	if listed.failed {
		return nil, false
	}
	segments := func(name string) []string {
		if dir != "." {
			name = strings.TrimPrefix(name, dir+"/")
		}
		return strings.Split(name, "/")
	}
	var directories []string
	found := make([]bool, len(patterns))
	for _, candidate := range listed.directories {
		included := false
		for i, pattern := range patterns {
			// Taking a hidden directory that Yarn leaves out only adds to
			// what runs with the project.
			if whole, _ := yarnMatch(pattern.segments, segments(candidate), true); whole {
				found[i], included = true, true
			}
		}
		if included {
			directories = append(directories, candidate)
		}
	}
	for i, pattern := range patterns {
		if !found[i] && !pattern.literal { // a member that is somewhere this code did not look
			return nil, false
		}
	}
	for _, unread := range listed.unread {
		name := segments(unread)
		for _, pattern := range patterns {
			whole, deeper := yarnMatch(pattern.segments, name, false)
			if !whole && !deeper {
				continue
			}
			if name[len(name)-1] == "node_modules" {
				// Yarn leaves out the node_modules of what a pattern matches,
				// and nothing else: "*/*" does take node_modules/left.
				if ignored, _ := yarnMatch(pattern.segments, name[:len(name)-1], false); ignored {
					continue
				}
			}
			if deeper {
				return nil, false
			}
			// A pattern that ends at the directory needs a package.json in it.
			if _, err := files.read(unread); !errors.Is(err, fs.ErrNotExist) {
				return nil, false
			}
		}
	}
	return directories, true
}

// yarnScopes returns the scope of each entry by its index. It follows the
// entries from the package.json of every member: what their dependencies
// reach runs with the project, and what only their development dependencies
// reach does not.
func yarnScopes(entries []yarnEntry, members []packageJSON, production []string) map[int]model.Scope {
	bySpecifier, byName := map[string][]string{}, map[string][]string{}
	for i, entry := range entries {
		key := strconv.Itoa(i)
		for _, specifier := range entry.specifiers {
			bySpecifier[specifier] = append(bySpecifier[specifier], key)
			name, value, _ := cutSpecifier(specifier)
			byName[name] = append(byName[name], key)
			// A patched package answers the requests for the package it patches.
			if patched, ok := strings.CutPrefix(value, "patch:"); ok {
				patched, _, _ = strings.Cut(patched, "#")
				if patched, err := url.PathUnescape(patched); err == nil {
					bySpecifier[patched] = append(bySpecifier[patched], key)
				}
			}
		}
	}
	own := map[string]bool{}
	for _, member := range members {
		own[member.Name] = true
	}
	resolved := yarnResolved(members)
	// find returns the entries that answer the requests, and whether the
	// lockfile has each of them.
	find := func(specifiers []string) ([]string, bool) {
		var found []string
		all := true
		for _, specifier := range specifiers {
			name, value, _ := cutSpecifier(specifier)
			switch {
			case resolved[name] && len(byName[name]) > 0:
				// A resolution can replace the request of one package only,
				// and the lockfile does not say whose. Any version could be meant.
				found = append(found, byName[name]...)
			case len(bySpecifier[specifier]) > 0:
				found = append(found, bySpecifier[specifier]...)
			case len(bySpecifier[name+"@npm:"+value]) > 0:
				found = append(found, bySpecifier[name+"@npm:"+value]...)
			case len(byName[name]) > 0:
				// The project's resolutions replace requests, so the range
				// does not lead anywhere. Any version could be meant.
				found = append(found, byName[name]...)
			case !own[name]: // members are followed from their own package.json
				all = false
			}
		}
		return found, all
	}
	requests := func(group map[string]string) []string {
		var specifiers []string
		for name, value := range group {
			specifiers = append(specifiers, name+"@"+value)
		}
		slices.Sort(specifiers)
		return specifiers
	}
	complete := true
	var runtime, development []string
	for _, member := range members {
		found, all := find(requests(member.Dependencies))
		optional, _ := find(requests(member.OptionalDependencies)) // Yarn may leave these out
		tools, allTools := find(requests(member.DevDependencies))
		complete = complete && all && allTools
		runtime = append(append(runtime, found...), optional...)
		if slices.Contains(production, npmDevelopment) {
			runtime = append(runtime, tools...)
		} else {
			development = append(development, tools...)
		}
	}
	if !complete {
		return nil
	}
	reached := graph{func(key string) ([]string, bool) {
		i, _ := strconv.Atoi(key)
		entry := entries[i]
		if entry.workspace != "" {
			return nil, true // lists development dependencies too; its package.json tells them apart
		}
		found, all := find(entry.dependencies)
		optional, _ := find(entry.optional)
		found = append(found, optional...)
		for _, peer := range entry.peers { // whichever version the user of the entry brings
			found = append(found, byName[peer]...)
		}
		return found, all
	}}.scopes(runtime, development)
	scopes := map[int]model.Scope{}
	for key, scope := range reached {
		i, _ := strconv.Atoi(key)
		scopes[i] = scope
	}
	return scopes
}

// yarnResolved returns the names of the packages that the "resolutions" of the
// members could replace. A key such as "**/a/pad" or "pad@npm:^1.0.0" names
// its package at the start or after a "/", so every name found there counts.
func yarnResolved(members []packageJSON) map[string]bool {
	resolved := map[string]bool{}
	for _, member := range members {
		for key := range member.Resolutions {
			parts := strings.Split(key, "/")
			for i, part := range parts {
				name, _, _ := cutSpecifier(part)
				resolved[name] = true
				if strings.HasPrefix(part, "@") && i+1 < len(parts) {
					name, _, _ = cutSpecifier(parts[i+1])
					resolved[part+"/"+name] = true
				}
			}
		}
	}
	return resolved
}

// packageFilesIn reads package.json files inside the project root, leaving
// out the same paths as the scan.
func packageFilesIn(root *os.Root, exclude []string) packageFiles {
	return packageFiles{
		read: func(dir string) ([]byte, error) { return readFile(root, path.Join(dir, "package.json")) },
		list: func(dir string) packageList {
			var list packageList
			err := fs.WalkDir(root.FS(), dir, func(name string, entry fs.DirEntry, err error) error {
				if err != nil {
					if entry == nil || name == dir {
						list.failed = true
					} else {
						list.unread = append(list.unread, name)
					}
					return skipUnreadable(entry)
				}
				if name == dir {
					return nil
				}
				manifest := entry.Name() == "package.json" && path.Dir(name) != dir
				folder, regular := entry.IsDir(), entry.Type().IsRegular()
				if entry.Type()&fs.ModeSymlink != 0 {
					info, err := root.Stat(name)
					switch {
					case err != nil && manifest: // leads outside the project, or nowhere
						list.unread = append(list.unread, path.Dir(name))
					case err != nil || info.IsDir():
						list.unread = append(list.unread, name)
					default:
						regular = info.Mode().IsRegular()
					}
				}
				switch {
				case glob.MatchAny(exclude, name):
					if folder {
						list.unread = append(list.unread, name)
						return fs.SkipDir
					}
					if manifest {
						list.unread = append(list.unread, path.Dir(name))
					}
				case folder && skippedDirectories[entry.Name()]:
					list.unread = append(list.unread, name)
					return fs.SkipDir
				case manifest && regular:
					list.directories = append(list.directories, path.Dir(name))
				}
				return nil
			})
			list.failed = list.failed || err != nil
			return list
		},
	}
}
