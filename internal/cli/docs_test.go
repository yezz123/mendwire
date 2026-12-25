package cli

import (
	"regexp"
	"slices"
	"strings"
	"testing"
)

var (
	helpCommand = regexp.MustCompile(`^  ([a-z][a-z-]*) {2,}\S`)
	helpFlag    = regexp.MustCompile(`^ +(?:-(\w), )?--([a-z][a-z-]*)`)
	tableFlag   = regexp.MustCompile("`--([a-z][a-z-]*)")
)

// commandHelp is what the help says about one command.
type commandHelp struct {
	path     []string
	commands []string
	flags    []string
}

func helpFor(t *testing.T, path ...string) commandHelp {
	t.Helper()
	help := commandHelp{path: path}
	part := ""
	for line := range strings.Lines(newApp(t).do(ExitOK, append(slices.Clone(path), "--help")...)) {
		line = strings.TrimSuffix(line, "\n")
		if line != "" && !strings.HasPrefix(line, " ") {
			part = line
			continue
		}
		if match := helpFlag.FindStringSubmatch(line); match != nil && strings.HasSuffix(part, "Flags:") {
			if match[2] != "help" && match[2] != "version" {
				help.flags = append(help.flags, match[2])
			}
		} else if match := helpCommand.FindStringSubmatch(line); match != nil && (strings.HasPrefix(part, "For ") || strings.HasSuffix(part, "Commands:")) {
			if match[1] != "help" {
				help.commands = append(help.commands, match[1])
			}
		}
	}
	return help
}

// docs/commands.md says that it has every command and every option.
func TestTheDocsNameEveryCommandAndOption(t *testing.T) {
	t.Parallel()
	page := read(t, "../../docs/commands.md")
	intro, _, _ := strings.Cut(page, "\n## ")
	root := helpFor(t)
	if len(root.commands) < 10 || len(root.flags) > 0 {
		t.Fatalf("the help reads differently now: %+v", root)
	}
	for _, name := range root.commands {
		help := helpFor(t, name)
		all := []commandHelp{help}
		for _, below := range help.commands {
			all = append(all, helpFor(t, name, below))
		}
		var section string
		for _, title := range []string{name, name + " " + strings.Join(help.commands, " ")} {
			if _, after, found := strings.Cut(page, "\n## "+title+"\n"); found {
				section, _, _ = strings.Cut(after, "\n## ")
			}
		}
		if section == "" {
			if !strings.Contains(intro, "`"+name+"`") {
				t.Errorf("docs/commands.md does not name %q", name)
			}
			if len(help.flags)+len(help.commands) > 0 {
				t.Errorf("docs/commands.md has no part about %q, which has options", name)
			}
			continue
		}
		known := []string{"config"} // the start of the page explains it for all
		for _, command := range all {
			if text := "mendwire " + strings.Join(command.path, " "); !strings.Contains(section, text) && len(command.path) > 1 {
				t.Errorf("docs/commands.md does not name %q", text)
			}
			for _, flag := range command.flags {
				if flag != "config" && !strings.Contains(section, "--"+flag) {
					t.Errorf("docs/commands.md does not name --%s of %q", flag, strings.Join(command.path, " "))
				}
			}
			known = append(known, command.flags...)
		}
		for _, match := range tableFlag.FindAllStringSubmatch(section, -1) {
			if !slices.Contains(known, match[1]) {
				t.Errorf("docs/commands.md names --%s, which %q does not have", match[1], name)
			}
		}
	}
	contains(t, intro, "`--config`", "`-c`")
}
