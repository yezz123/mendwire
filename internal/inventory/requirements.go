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
	pinnedVersion   = regexp.MustCompile(`^={2,3}\s*([^\s,;#*]+)\s*$`)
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

// requirement reads one requirement. It reports false for a comment, an option,
// a URL, a local path and prose.
func requirement(line string) (model.Component, bool) {
	line = requirementNote.ReplaceAllString(line, "")
	line, _, _ = strings.Cut(line, ";")  // environment markers
	line, _, _ = strings.Cut(line, " -") // options, such as --hash and -C
	line = strings.TrimSpace(line)
	match := requirementLine.FindStringSubmatch(line)
	if match == nil || strings.Contains(line, "://") || strings.HasPrefix(match[2], "@") {
		return model.Component{}, false
	}
	name := normalizePython(match[1])
	if pin := pinnedVersion.FindStringSubmatch(match[2]); pin != nil {
		return pkg(model.EcosystemPyPI, name, pin[1], "", 0)
	}
	return model.Component{Kind: model.KindPackage, Ecosystem: model.EcosystemPyPI, Name: name, Floating: true}, true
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
