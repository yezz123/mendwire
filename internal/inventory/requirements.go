package inventory

import (
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/yezz123/mendwire/internal/glob"
	"github.com/yezz123/mendwire/internal/model"
)

var (
	// pip begins a new line after each of these too, also in a comment.
	requirementEnd  = regexp.MustCompile(`[\r\v\f\x1c-\x1e\x{85}\x{2028}\x{2029}]`)
	requirementNote = regexp.MustCompile(`(^|\s)#.*`)
	requirementLine = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*((?:[=<>!~@(].*)?)$`)
	pinnedVersion   = regexp.MustCompile(`^={2,3}\s*(v?\d[^\s,;#*$]*)\s*$`) // pip fills in "3.${MINOR}"
	// requirementAddress matches an address or a package file in a folder, with or
	// without a name before it. An address begins with a letter, and a file with
	// anything but "-": "-ihttps://pypi.org/simple" is an option. There can be a
	// space in a path such as "./my wheels/idna-3.10.zip".
	requirementAddress = regexp.MustCompile(`^(?:(?:-e|--editable)[\s=]*["']?)?(?:([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*@\s*)?` +
		`([A-Za-z][\w.+-]*(?:://|@[\w.-]+:)\S+|(?:[^\s-]\S*|(?:\.{0,2}|[A-Za-z]:)[/\\].*)` + pythonArchive + `(?:#\S*)?)(?:\[[^\]]*\])?$`)
	// requirementEgg matches the name that an address can give itself, without the
	// version that some write behind it.
	requirementEgg = regexp.MustCompile(`[#&]egg=([A-Za-z0-9][\w.]*(?:-[A-Za-z][\w.]*)*)`)
)

// parseRequirements puts a line that ends in "\" together with the next one, as
// pip does.
func parseRequirements(file string, data []byte) ([]model.Component, error) {
	var components []model.Component
	var begun strings.Builder // the lines before in a requirement of several lines
	first := 0
	for number, text := range strings.Split(string(data)+"\n", "\n") {
		for _, line := range requirementEnd.Split(strings.TrimSuffix(text, "\r"), -1) {
			if begun.Len() == 0 {
				first = number + 1
			}
			isNote := strings.HasPrefix(strings.TrimSpace(line), "#") // it does not go on, whatever its end is
			if strings.HasSuffix(line, `\`) && !isNote {
				begun.WriteString(strings.Trim(line, `\`))
				continue
			}
			if isNote {
				line = ""
			}
			if component, ok := requirement(begun.String() + line); ok {
				component.Path, component.Line = file, first
				components = append(components, component)
			}
			begun.Reset()
		}
	}
	return components, nil
}

// bareRequirement leaves out what can stand behind a requirement.
func bareRequirement(line string) string {
	line = strings.TrimSpace(requirementNote.ReplaceAllString(line, ""))
	line, _, _ = strings.Cut(line, ";")  // environment markers
	line, _, _ = strings.Cut(line, " -") // options, such as --hash and -C
	return strings.TrimSpace(line)
}

// RequirementIsAddress reports whether a requirement names a package file, or the
// address of one, so that no other version can be written into it.
func RequirementIsAddress(line string) bool {
	return requirementAddress.MatchString(bareRequirement(line))
}

// requirement reads one requirement. It reports false for a comment, an option,
// a local folder and prose.
func requirement(line string) (model.Component, bool) {
	line = bareRequirement(line)
	if match := requirementAddress.FindStringSubmatch(line); match != nil {
		return requirementAt(strings.TrimRight(match[2], `"'`), normalizePython(match[1]))
	}
	match := requirementLine.FindStringSubmatch(line)
	if match == nil || strings.Contains(line, "://") {
		return model.Component{}, false
	}
	name := normalizePython(match[1])
	if pin := pinnedVersion.FindStringSubmatch(match[2]); pin != nil {
		return pkg(model.EcosystemPyPI, name, pin[1], "", 0)
	}
	return unpinned(model.EcosystemPyPI, name), true
}

// requirementAt reads a requirement with an address. Without a release in it,
// as in that of a Git repository, nobody can tell the version. It reports false
// for a folder without a name, which is a part of the project. With a name, it can
// be where Conda has built a package.
func requirementAt(address, name string) (model.Component, bool) {
	place, _, _ := strings.Cut(address, "#")
	isFolder := name == "" && strings.HasPrefix(address, "file:") && !packageFile.MatchString(place)
	if egg := requirementEgg.FindStringSubmatch(address); name == "" && egg != nil {
		name = normalizePython(egg[1])
	}
	if release, ok := (pythonRelease{name: name}).behind(address); ok {
		return pkg(model.EcosystemPyPI, release.name, release.version, "", 0)
	}
	return unpinned(model.EcosystemPyPI, name), !isFolder
}

// includedList matches a line in which a list of requirements includes another.
var includedList = regexp.MustCompile(`^[ \t]*(?:-[rc]|--(?:requirement|constraint)\b)[ \t=]*["']?([^\s"'#]+)`)

// includeRequirements also reads the lists that others include, because their own
// names often do not say what they hold.
func (p *project) includeRequirements() {
	lists := slices.DeleteFunc(slices.Clone(p.Files), func(name string) bool { return !RequirementsFile(name) })
	found := map[string]bool{} // false for a list that is not there
	for _, name := range p.Files {
		found[name] = true
	}
	for i := 0; i < len(lists); i++ { // the lists that this finds can include others
		data, _ := readFile(p.root, lists[i])
		missing := false
		for line := range strings.Lines(string(data)) {
			match := includedList.FindStringSubmatch(line)
			if match == nil {
				continue
			}
			name := path.Join(path.Dir(lists[i]), match[1])
			if glob.MatchAny(p.options.Exclude, name) {
				continue
			}
			if _, known := found[name]; !known {
				info, err := p.root.Lstat(name)
				if found[name] = err == nil && info.Mode().IsRegular(); found[name] {
					p.read(p.root, name, parseRequirements)
					lists = append(lists, name)
				}
			}
			missing = missing || !found[name]
		}
		if missing { // the address of the list could hold a password
			p.Notices = append(p.Notices, model.Notice{
				Title: "Included requirements were not checked", Detail: lists[i] + " includes a list that is no file of the project.", Path: lists[i],
			})
		}
	}
}
