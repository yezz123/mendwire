package inventory

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path"
	"slices"
	"strings"
	"sync"

	"github.com/yezz123/mendwire/internal/glob"
)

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
	// paths, installed packages, folders that cannot be read, and links, which
	// Yarn follows.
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

// packageFilesIn reads package.json files inside the project root, leaving
// out the same paths as the scan.
func packageFilesIn(root *os.Root, exclude []string) packageFiles {
	return packageFiles{
		read: func(dir string) ([]byte, error) { return readFile(root, path.Join(dir, "package.json")) },
		list: func(dir string) packageList { return listPackages(root, dir, exclude) },
	}
}

// listPackages walks the directories below dir, without the excluded paths.
func listPackages(root *os.Root, dir string, exclude []string) packageList {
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
		case folder && Installed(root.FS(), name):
			list.unread = append(list.unread, name)
			return fs.SkipDir
		case manifest && regular:
			list.directories = append(list.directories, path.Dir(name))
		}
		return nil
	})
	list.failed = list.failed || err != nil
	return list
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
	slices.Sort(directories)
	directories = slices.Compact(directories) // many entries can name one folder
	var members []packageJSON
	total := 0
	for i := 0; i < len(directories); i++ {
		data, err := files.read(directories[i])
		total += len(data) // links can lead many folders to one large file
		var member packageJSON
		if err != nil || total > maxFileSize || decodeJSON(data, &member) != nil {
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
	case decodeJSON(workspaces, &list) == nil:
	case decodeJSON(workspaces, &object) == nil:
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

// match walks the pattern along a path. Whole says that the pattern matches
// the path. Deeper says that it could match something inside the path: the
// path ends before the pattern does, or the pattern ends with "**". "**"
// stands for any number of segments. Yarn does not let "*", "?" and "**"
// match a name that starts with a dot, and hidden says whether they may here.
func (p yarnPattern) match(name []string, hidden bool) (whole, deeper bool) {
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
	for _, segment := range p.segments {
		deeper = deeper || reached[len(name)]
		next := make([]bool, len(name)+1)
		for i := range reached {
			switch {
			case segment == "**":
				next[i] = reached[i] || i > 0 && next[i-1] && matches("*", name[i-1])
			case reached[i] && i < len(name) && matches(segment, name[i]):
				next[i+1] = true
			}
		}
		reached = next
	}
	whole = reached[len(name)]
	return whole, deeper || whole && len(p.segments) > 0 && p.segments[len(p.segments)-1] == "**"
}

// couldMatchIn reports whether the pattern could take a member at or below a
// directory that the walk did not look into. isPackage says whether the
// directory itself could be one.
func (p yarnPattern) couldMatchIn(directory []string, isPackage func() bool) bool {
	whole, deeper := p.match(directory, false)
	if !whole && !deeper {
		return false
	}
	if last := len(directory) - 1; directory[last] == "node_modules" {
		// Yarn leaves out the node_modules of what a pattern matches, and
		// nothing else: "*/*" does take node_modules/left.
		if ignored, _ := p.match(directory[:last], false); ignored {
			return false
		}
	}
	return deeper || isPackage()
}

// These limit how many parts of patterns are compared with how many parts of
// paths, and the same for their letters. A crafted package.json could keep a run
// busy for hours. A large project needs less than a hundredth of it.
const (
	maxPatternSteps   = 100_000_000
	maxPatternLetters = 5_000_000_000
)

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
	parts, places, letters := 0, 0, 0
	for _, pattern := range patterns {
		parts += len(pattern.segments)
	}
	for _, name := range slices.Concat(listed.directories, listed.unread) {
		places += strings.Count(name, "/") + 2
		letters += len(name)
	}
	if parts*places > maxPatternSteps || len(workspaces)*letters > maxPatternLetters {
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
			if whole, _ := pattern.match(segments(candidate), true); whole {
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
		isPackage := sync.OnceValue(func() bool {
			_, err := files.read(unread)
			return !errors.Is(err, fs.ErrNotExist)
		})
		if slices.ContainsFunc(patterns, func(p yarnPattern) bool { return p.couldMatchIn(segments(unread), isPackage) }) {
			return nil, false
		}
	}
	return directories, true
}
