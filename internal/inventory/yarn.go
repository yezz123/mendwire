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
	yarnVersion    = regexp.MustCompile(`^  version:?\s+"?([^"\s]*)"?\s*$`)
	yarnResolution = regexp.MustCompile(`^  resolution:\s+"(.+)@(npm|workspace):([^"]+)"\s*$`)
	yarnName       = regexp.MustCompile(`^(@[\w.~-]+/)?[\w.~-]+$`)
	// yarnFolder matches a range that leads to a folder, or to an archive when
	// yarnArchive matches it too.
	yarnFolder  = regexp.MustCompile(`^(?:workspace:|link:|portal:|file:|\.{0,2}/)`)
	yarnArchive = regexp.MustCompile(`\.(?:tgz|tar\.gz)(?:::.*)?$`)
)

// yarnLock returns a parser that takes the scopes from the package.json files
// of the project.
func yarnLock(files packageFiles) parser {
	return func(file string, data []byte) ([]model.Component, error) {
		blocks, err := yarnBlocks(string(data))
		if err != nil {
			return nil, err
		}
		entries := make([]yarnEntry, len(blocks))
		for i, block := range blocks {
			if entries[i], err = block.read(file); err != nil {
				return nil, err
			}
		}
		var scopes map[int]model.Scope
		if members, ok := yarnMembers(path.Dir(file), entries, files); ok {
			scopes = yarnScopes(entries, members)
		}
		var components []model.Component
		for i, entry := range entries {
			if entry.component != nil {
				entry.component.Scope = scopes[i]
				components = append(components, *entry.component)
			}
		}
		return components, nil
	}
}

// yarnBlock is an entry of yarn.lock as it is written: the requests in its key,
// and the indented lines below.
type yarnBlock struct {
	number     int // of the line with the key
	specifiers []string
	lines      []yarnLine
}

type yarnLine struct {
	number int
	text   string
}

// yarnBlocks reads both the classic format and the YAML of later versions,
// which share the same shape line by line. A line outside an entry that is
// not understood is an error: reading on would attach the fields that follow
// to the wrong entry, and a package would be missing without a word.
func yarnBlocks(text string) ([]yarnBlock, error) {
	var blocks []yarnBlock
	lines := strings.Split(text, "\n")
	for i := 0; i < len(lines); i++ {
		line := strings.TrimSuffix(lines[i], "\r")
		if line == "" || line[0] == '#' {
			continue
		}
		if line[0] == ' ' {
			if last := len(blocks) - 1; last >= 0 {
				blocks[last].lines = append(blocks[last].lines, yarnLine{i + 1, line})
			}
			continue
		}
		key, found := strings.CutSuffix(strings.TrimRight(line, " \t"), ":")
		if explicit, ok := strings.CutPrefix(line, "? "); ok {
			// YAML asks for this form when a key is longer than 1024
			// characters. A line with only ":" has to follow.
			if i++; i == len(lines) {
				return nil, errors.New("not a yarn.lock we understand: it ends after a key that starts with \"?\"")
			}
			if strings.TrimRight(strings.TrimSuffix(lines[i], "\r"), " \t") != ":" {
				return nil, fmt.Errorf("line %d: not a yarn.lock line we understand: a key that starts with \"?\" needs a line with only \":\" after it", i+1)
			}
			key, found = strings.TrimRight(explicit, " \t"), true
		}
		specifiers, ok := yarnSpecifiers(key)
		if !found || !ok {
			return nil, fmt.Errorf("line %d: not a yarn.lock line we understand", i+1)
		}
		blocks = append(blocks, yarnBlock{number: i + 1, specifiers: specifiers})
	}
	return blocks, nil
}

// yarnEntry is what a block of yarn.lock says.
type yarnEntry struct {
	// specifiers are the "name@range" requests that the entry answers.
	specifiers []string
	// component is the package, or nil when the entry names no release.
	component *model.Component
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

// read returns what the fields of the block say.
func (b yarnBlock) read(file string) (yarnEntry, error) {
	entry := yarnEntry{specifiers: b.specifiers}
	name := yarnPackageName(b.specifiers[0])
	versions := 0
	field := "" // the one that the deeper lines belong to
	for _, line := range b.lines {
		switch {
		case strings.HasPrefix(line.text, "     "): // deeper than a dependency
			continue
		case strings.HasPrefix(line.text, "   "):
			entry.addDependency(field, line.text)
			continue
		}
		field = strings.TrimSuffix(strings.TrimSpace(line.text), ":")
		if match := yarnVersion.FindStringSubmatch(line.text); match != nil {
			versions++
			if component, ok := pkg(model.EcosystemNPM, name, match[1], file, line.number); ok {
				entry.component = &component
			}
		}
		match := yarnResolution.FindStringSubmatch(line.text)
		switch {
		case match == nil:
		case match[2] == "workspace": // a member can answer the request for a release
			entry.workspace, entry.component = match[3], nil
		case entry.component != nil:
			entry.component.Name = match[1] // resolves aliases
		}
	}
	// Yarn writes one for every package. A broken file has other words with a
	// colon too, and Yarn also reads forms that it never writes, such as
	// "version" in quotes.
	if versions != 1 {
		return entry, fmt.Errorf("line %d: not a yarn.lock line we understand: a package needs one version below it", b.number)
	}
	if entry.component != nil && strings.Contains(entry.component.Name+entry.component.Version, `\`) {
		return entry, fmt.Errorf("line %d: not a yarn.lock line we understand: a name or a version has a backslash", b.number)
	}
	return entry, nil
}

// addDependency reads a line below a field. It is `name "^1.0.0"` in the
// classic format and `name: "npm:^1.0.0"` later.
func (e *yarnEntry) addDependency(field, line string) {
	name, value, _ := strings.Cut(strings.TrimSpace(line), " ")
	name = strings.Trim(strings.TrimSuffix(name, ":"), `"`)
	request := name + "@" + strings.Trim(value, `" `)
	switch field {
	case "dependencies":
		e.dependencies = append(e.dependencies, request)
	case "optionalDependencies":
		e.optional = append(e.optional, request)
	case "peerDependencies":
		e.peers = append(e.peers, name)
	}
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
		name, _, found := cutSpecifier(specifier)
		switch {
		case found && name != "", specifier == "__metadata":
		case yarnName.MatchString(specifier): // the first versions of Yarn write no range after `yarn add pad`
			specifier += "@"
		default:
			return nil, false
		}
		specifiers = append(specifiers, specifier)
	}
	return specifiers, true
}

// yarnPackageName returns the package that a request asks for, or "" for a
// folder of the project. The public registry can have another one of that name.
func yarnPackageName(specifier string) string {
	name, value, found := cutSpecifier(specifier)
	if !found || yarnFolder.MatchString(value) && !yarnArchive.MatchString(value) {
		return ""
	}
	if alias, ok := strings.CutPrefix(value, "npm:"); ok {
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
