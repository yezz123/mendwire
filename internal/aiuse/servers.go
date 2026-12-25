package aiuse

import (
	"bytes"
	"cmp"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"maps"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/yezz123/mendwire/internal/inventory"
)

// reader reads the tool servers in the settings of an agent.
type reader func(data []byte) ([]server, error)

// server is an entry in the settings of an agent. It can hold keys, so nothing
// else of it leaves this file.
type server struct {
	name    string
	line    int
	command []string
	address string
}

// serversIn returns what reads a file, or nil when agents keep no servers in a
// file with this name.
func serversIn(name string) reader {
	name = strings.ToLower(name)
	switch path.Base(name) {
	case ".mcp.json", "mcp.json", "mcp_config.json", "mcp-config.json", "claude_desktop_config.json", "opencode.json", "opencode.jsonc":
		return fromJSON
	case "settings.json", "settings.local.json":
		switch path.Base(path.Dir(name)) {
		case ".claude", ".gemini", ".qwen", ".zed":
			return fromJSON
		}
	case "config.toml":
		if path.Base(path.Dir(name)) == ".codex" {
			return fromTOML
		}
	}
	return nil
}

// settings has every name that an agent gives to its list of servers.
type settings struct {
	Usual    map[string]json.RawMessage `json:"mcpServers"`
	VSCode   map[string]json.RawMessage `json:"servers"`
	Zed      map[string]json.RawMessage `json:"context_servers"`
	OpenCode map[string]json.RawMessage `json:"mcp"`
	Codex    map[string]json.RawMessage `json:"mcp_servers"`
}

func fromJSON(data []byte) ([]server, error) {
	var all settings
	// Agents allow comments. A name that is there twice can hide a server, and no
	// agent says which one counts, so that is an error.
	if err := jsonv2.Unmarshal(plainJSON(data), &all); err != nil {
		return nil, err
	}
	return all.servers(data, func(name string) *regexp.Regexp {
		text, _ := json.Marshal(name) // a text can always be written
		return regexp.MustCompile(regexp.QuoteMeta(string(text)) + `\s*:`)
	}), nil
}

func fromTOML(data []byte) ([]server, error) {
	var all settings
	if err := inventory.DecodeTOML(data, &all); err != nil {
		return nil, err
	}
	return all.servers(data, func(name string) *regexp.Regexp {
		return regexp.MustCompile(`mcp_servers\s*\.\s*["']?` + regexp.QuoteMeta(name) + `\b`)
	}), nil
}

// servers returns the entries by name. Pattern finds the line of one.
func (s settings) servers(data []byte, pattern func(name string) *regexp.Regexp) []server {
	var all []server
	for _, group := range []map[string]json.RawMessage{s.Usual, s.VSCode, s.Zed, s.OpenCode, s.Codex} {
		for _, name := range slices.Sorted(maps.Keys(group)) {
			var entry struct {
				Command   json.RawMessage `json:"command"` // a program, or a list with its options
				Args      []any           `json:"args"`
				URL       any             `json:"url"`
				HTTPURL   any             `json:"httpUrl"`
				ServerURL any             `json:"serverUrl"`
			}
			if jsonv2.Unmarshal(group[name], &entry) != nil {
				entry.Command = nil // some other setting, or one that no agent can use
			}
			one := server{name: name, address: cmp.Or(text(entry.URL), text(entry.HTTPURL), text(entry.ServerURL))}
			var program string
			if json.Unmarshal(entry.Command, &program) == nil {
				if one.command = strings.Fields(program); len(one.command) > 1 && strings.Contains(one.command[0], `\`) { // C:\Program Files
					one.command = []string{program}
				}
			} else {
				_ = json.Unmarshal(entry.Command, &one.command) // stays empty when it is no list of texts
			}
			for _, arg := range entry.Args {
				one.command = append(one.command, text(arg))
			}
			if len(one.command) == 0 && one.address == "" {
				continue // such as "mcp": {"allowed": [...]} of Gemini
			}
			if at := pattern(name).FindIndex(data); at != nil {
				one.line = 1 + bytes.Count(data[:at[0]], []byte{'\n'})
			}
			all = append(all, one)
		}
	}
	return all
}

func text(value any) string {
	found, _ := value.(string)
	return found
}

// harmless is the form of a name that can be shown. Everything else could be a key.
var harmless = regexp.MustCompile(`^@?[\w.-]{1,60}(/[\w.-]{1,60}){0,3}$`)

func shown(name, otherwise string) string {
	if harmless.MatchString(name) {
		return name
	}
	return otherwise
}

func (s server) use() Use {
	use := Use{Kind: Server, Name: shown(s.name, "one with an unusual name")}
	if len(s.command) == 0 {
		use.Detail = "at an unknown address"
		if address, err := url.Parse(s.address); err == nil && address.Hostname() != "" {
			use.Detail = "at " + shown(address.Hostname(), "an unusual address")
		}
		return use
	}
	program, args := base(s.command[0]), s.command[1:]
	if program == "cmd" && len(args) > 1 && strings.EqualFold(args[0], "/c") { // how npx starts on Windows
		program, args = base(args[1]), args[2:]
	}
	name, version, downloads := download(program, args)
	use.Detail = "starts " + shown(program, "a program")
	if !downloads {
		return use
	}
	use.Detail += " " + shown(name, "a package")
	if use.AnyVersion = !fixed(version); !use.AnyVersion {
		use.Detail += " " + shown(strings.TrimPrefix(version, "sha256:"), "in one version")
	}
	return use
}

// base returns the name of a program without its folder.
func base(program string) string {
	name := path.Base(strings.ReplaceAll(program, `\`, "/"))
	return strings.TrimSuffix(strings.TrimSuffix(name, ".exe"), ".cmd")
}

// starters download a package and run it. Each has the words before the name of
// the package, and the options that take a value.
var starters = []struct {
	program string
	words   []string
	from    []string // options that name the package themselves
	values  []string // other options with a value
}{
	{"npx", nil, []string{"-p", "--package"}, []string{"-c", "--call", "-w", "--workspace"}},
	{"bunx", nil, []string{"-p", "--package"}, nil},
	{"npm", []string{"exec"}, []string{"--package"}, []string{"-c", "--call", "-w", "--workspace"}},
	{"npm", []string{"x"}, []string{"--package"}, []string{"-c", "--call", "-w", "--workspace"}},
	{"pnpm", []string{"dlx"}, []string{"--package"}, nil},
	{"yarn", []string{"dlx"}, []string{"-p", "--package"}, nil},
	{"bun", []string{"x"}, []string{"-p", "--package"}, nil},
	{"uvx", nil, []string{"--from"}, uvValues},
	{"uv", []string{"tool", "run"}, []string{"--from"}, uvValues},
	{"pipx", []string{"run"}, []string{"--spec"}, []string{"--python", "--pip-args", "--index-url"}},
	{"docker", []string{"run"}, nil, dockerValues},
	{"docker", []string{"container", "run"}, nil, dockerValues},
	{"podman", []string{"run"}, nil, dockerValues},
}

var (
	uvValues     = []string{"-p", "--python", "--with", "--with-editable", "--with-requirements", "--index", "--index-url", "--default-index", "--extra-index-url", "--env-file", "--directory"}
	dockerValues = []string{
		"-e", "--env", "--env-file", "-v", "--volume", "--mount", "--tmpfs", "-p", "--publish", "--name", "--network", "--net", "-u", "--user", "-w", "--workdir",
		"--platform", "--entrypoint", "--pull", "-l", "--label", "--add-host", "-h", "--hostname", "-m", "--memory", "--cpus", "--gpus", "--cap-add", "--cap-drop",
		"--security-opt", "--restart", "--log-driver", "--log-opt", "--ulimit", "--dns", "--device", "--stop-timeout",
	}
)

// download returns the package that a command downloads and starts.
func download(program string, args []string) (name, version string, downloads bool) {
	args = slices.DeleteFunc(slices.Clone(args), func(arg string) bool { return arg == "--" })
	for _, starter := range starters {
		if program != starter.program || len(args) < len(starter.words) || !slices.Equal(args[:len(starter.words)], starter.words) {
			continue
		}
		rest, first := args[len(starter.words):], ""
		for i := 0; i < len(rest); i++ {
			option, value, joined := strings.Cut(rest[i], "=")
			switch {
			case !strings.HasPrefix(rest[i], "-"):
				first = cmp.Or(first, rest[i])
			case slices.Contains(starter.from, option):
				if !joined && i+1 < len(rest) {
					value = rest[i+1]
				}
				name, version = split(program, value)
				return name, version, true
			case !joined && slices.Contains(starter.values, option):
				i++
			}
			if first != "" {
				break
			}
		}
		if first == "" || strings.HasPrefix(first, ".") || strings.HasPrefix(first, "/") { // a folder of this computer
			return "", "", false
		}
		name, version = split(program, first)
		return name, version, true
	}
	return "", "", false
}

// split takes the version off the name of a package or an image.
func split(program, text string) (name, version string) {
	switch program {
	case "docker", "podman":
		if name, digest, found := strings.Cut(text, "@"); found {
			name, _, _ = strings.Cut(name, ":")
			return name, digest
		}
		if at := strings.LastIndex(text, ":"); at > strings.LastIndex(text, "/") {
			return text[:at], text[at+1:]
		}
		return text, ""
	case "uvx", "uv", "pipx":
		if name, version, found := strings.Cut(text, "=="); found {
			name, _, _ = strings.Cut(name, "[")
			return name, version
		}
	}
	if at := strings.LastIndex(text, "@"); at > 0 {
		return text[:at], text[at+1:]
	}
	return text, ""
}

// exact is one version: a number with at least two dots or a tag with a number in
// it, a commit, or a digest.
var exact = regexp.MustCompile(`^(v?\d+(\.\d+){1,3}([-+._]?[\w.+-]+)?|[0-9a-f]{40}|sha256:[0-9a-f]{64})$`)

func fixed(version string) bool { return exact.MatchString(version) }

// plainJSON blanks out comments, and commas at the end of a list. The length
// stays the same.
func plainJSON(data []byte) []byte {
	out := bytes.Clone(data)
	blank := func(from, to int) {
		for i := from; i < to; i++ {
			if out[i] != '\n' {
				out[i] = ' '
			}
		}
	}
	comma := -1 // with only blanks behind it
	for i := 0; i < len(out); i++ {
		switch {
		case out[i] == '"':
			for i++; i < len(out) && out[i] != '"'; i++ {
				if out[i] == '\\' {
					i++
				}
			}
			comma = -1
		case bytes.HasPrefix(out[i:], []byte("//")):
			end := bytes.IndexByte(out[i:], '\n')
			if end < 0 {
				end = len(out) - i
			}
			blank(i, i+end)
			i += end - 1
		case bytes.HasPrefix(out[i:], []byte("/*")):
			end := bytes.Index(out[i+2:], []byte("*/"))
			if end < 0 {
				return out // no JSON
			}
			blank(i, i+end+4)
			i += end + 3
		case out[i] == ',':
			comma = i
		case out[i] == '}' || out[i] == ']':
			if comma >= 0 {
				out[comma] = ' '
			}
			comma = -1
		case out[i] > ' ':
			comma = -1
		}
	}
	return out
}
