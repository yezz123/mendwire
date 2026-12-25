package aiuse

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const secret = "sk-" + "AbCdEf0123456789" // in two parts, so that no scanner takes it for a real one

// find writes the files and returns the list as lines of text.
func find(t *testing.T, files map[string]string, exclude ...string) ([]string, List) {
	t.Helper()
	dir := t.TempDir()
	for name, text := range files {
		path := filepath.Join(dir, name)
		if err := errors.Join(os.MkdirAll(filepath.Dir(path), 0o750), os.WriteFile(path, []byte(text), 0o600)); err != nil {
			t.Fatal(err)
		}
	}
	list, err := Find(dir, exclude)
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, use := range list.Uses {
		line := []string{string(use.Kind), use.Name}
		if use.Detail != "" {
			line = append(line, use.Detail)
		}
		if use.AnyVersion {
			line = append(line, "(any version)")
		}
		for _, place := range use.Places {
			line = append(line, fmt.Sprintf("%s:%d", place.File, place.Line))
		}
		lines = append(lines, strings.Join(line, " "))
	}
	if text, err := json.Marshal(list); err != nil || strings.Contains(string(text), secret) || strings.Contains(fmt.Sprint(list), secret) {
		t.Errorf("a secret is in the list, or it is no JSON (%v): %s", err, text)
	}
	return lines, list
}

func TestWhatAProjectUses(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		files map[string]string
		want  []string
	}{
		"code": {map[string]string{
			"src/a.ts": "import OpenAI from \"openai\"\nimport { generateText } from 'ai'\nconst model = 'gpt-6.3-astra', again = 'gpt-6.3-astra'\n",
			"src/b.py": "import os\nfrom google import genai\n  import anthropic, json\nfrom langgraph.graph import Graph\nask(model=\"claude-sonnet-5-6\")\n",
			"c.go":     "package c\n\nimport \"github.com/openai/openai-go/v3\"\n",
			"d.rb":     "require 'openai'\n", "e.sh": "curl https://api.mistral.ai/v1 -H \"Authorization: " + secret + "\"\n",
			"f.ipynb": `{"cells": [{"source": ["import os\n", "from litellm import completion\n"]}]}`,
		}, []string{
			"provider Anthropic src/b.py:3", "provider Google Gemini src/b.py:2", "provider Mistral AI e.sh:1", "provider OpenAI c.go:3 d.rb:1 src/a.ts:1",
			"model claude-sonnet-5-6 src/b.py:5", "model gpt-6.3-astra src/a.ts:3", "library LangGraph src/b.py:4", "library LiteLLM f.ipynb:1", "library Vercel AI SDK src/a.ts:2",
		}},
		"packages that somebody asks for": {map[string]string{
			"package.json": "{\"dependencies\": {\n  \"ai\": \"^7\",\n  \"@anthropic-ai/sdk\": \"1\"}}", "requirements-dev.txt": "# tools\nollama>=1\nopenai[voice]==2.1\n",
			"pyproject.toml": "[project]\ndependencies = [\n  \"mcp>=2\",\n]\n[tool.poetry.dependencies]\ncrewai = \"1\"\n", "Gemfile": "gem \"ruby-openai\", \"9\"\n",
		}, []string{
			"provider Anthropic package.json:3", "provider Ollama requirements-dev.txt:2", "provider OpenAI Gemfile:1 requirements-dev.txt:3",
			"library CrewAI pyproject.toml:6", "library Model Context Protocol pyproject.toml:3", "library Vercel AI SDK package.json:2",
		}},
		"other words": {map[string]string{
			"a.ts": "import x from './openai'\nimport y from 'ai-tools'\nconst openai = 1, MY_OPENAI_API_KEY_2 = 2, z = 'my-gpt-4', cli = 'claude-code', f = 'gpt-4.js'\n",
			"b.py": "from openair import ai\nimport ai\nfrom .openai import x\nreplicate = 1\n", "README.md": "We use api.openai.com and gpt-6.\n",
			"package-lock.json": `{"packages": {"node_modules/openai": {}}, "x": "api.openai.com"}`, "go.sum": "github.com/openai/openai-go v1\n", "app.min.js": "'api.openai.com'",
			"node_modules/x/index.js": "import 'openai'", "logo.png": "api.openai.com", "old/a.py": "import openai",
		}, nil},
		"agents": {map[string]string{
			"AGENTS.md": "", "sub/CLAUDE.md": "", ".cursor/rules/a.mdc": "", ".github/copilot-instructions.md": "", "docs/copilot-instructions.md": "",
			".github/workflows/a.yml": "steps:\n  - uses: anthropics/claude-code-action@v1\n  - run: npx @openai/codex exec\n",
		}, []string{
			"agent any that reads AGENTS.md AGENTS.md:0", "agent Claude Code .github/workflows/a.yml:2 sub/CLAUDE.md:0", "agent Codex .github/workflows/a.yml:3",
			"agent Cursor .cursor:0", "agent GitHub Copilot .github/copilot-instructions.md:0",
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, list := find(t, tt.files, "old")
			if !slices.Equal(got, tt.want) || len(list.Problems)+len(list.Notices) != 0 {
				t.Errorf("got  %q\nwant %q\n%v %v", got, tt.want, list.Problems, list.Notices)
			}
		})
	}
}

func TestToolServers(t *testing.T) {
	t.Parallel()
	entry := func(program string, args ...string) string {
		text, _ := json.Marshal(map[string]any{"command": program, "args": args, "env": map[string]string{"KEY": secret}})
		return string(text)
	}
	for text, want := range map[string]string{
		entry("npx", "-y", "@acme/files@1.2.3", "/srv/"+secret):                                                  "starts npx @acme/files 1.2.3",
		entry("npx", "-y", "@acme/files", "/srv"):                                                                "starts npx @acme/files (any version)",
		entry("npx", "--package=@acme/a@latest", "run-a"):                                                        "starts npx @acme/a (any version)",
		entry("npx", "-c", secret, "acme@^1.2.3"):                                                                "starts npx acme (any version)",
		entry("npm", "exec", "--", "acme@2.0.0-rc.1"):                                                            "starts npm acme 2.0.0-rc.1",
		entry(`C:\Program Files\nodejs\npx.cmd`, "acme"):                                                         "starts npx acme (any version)",
		entry("cmd", "/c", "npx", "-y", "acme@1.0.0"):                                                            "starts npx acme 1.0.0",
		entry("npx", "./tools/server"):                                                                           "starts npx",
		entry("uvx", "--python", "3.14", "--from", "acme[db]==1.2.3", "acme-db"):                                 "starts uvx acme 1.2.3",
		entry("uvx", "acme-db@latest"):                                                                           "starts uvx acme-db (any version)",
		entry("uvx", "--from", "git+https://"+secret+"@example.com/x", "x"):                                      "starts uvx a package (any version)",
		entry("docker", "run", "-i", "--rm", "-e", "KEY="+secret, "ghcr.io/acme/tools:latest"):                   "starts docker ghcr.io/acme/tools (any version)",
		entry("docker", "run", "--name=x", "acme/tools@sha256:"+strings.Repeat("a", 64)):                         "starts docker acme/tools in one version",
		entry("docker", "run", "acme/tools:1.2.3"):                                                               "starts docker acme/tools 1.2.3",
		entry("/opt/acme/bin/server", "--key", secret):                                                           "starts server",
		entry("KEY=" + secret):                                                                                   "starts a program",
		entry("npx " + secret + "/a/b/c/d/e"):                                                                    "starts npx a package (any version)",
		`{"type": "http", "url": "https://` + secret + `@mcp.example.com:8443/` + secret + `?k=` + secret + `"}`: "at mcp.example.com",
		`{"httpUrl": "` + secret + `"}`:                                                                          "at an unknown address",
		`{"type": "local", "command": ["npx", "-y", "acme"]}`:                                                    "starts npx acme (any version)",
	} {
		got, _ := find(t, map[string]string{".mcp.json": "{\"mcpServers\": {\n\"tools\": " + text + "}}"})
		if want = "tool server tools " + want + " .mcp.json:2"; len(got) != 1 || got[0] != want {
			t.Errorf("%s\ngot  %q\nwant %q", text, got, want)
		}
	}
}

func TestWhereToolServersAre(t *testing.T) {
	t.Parallel()
	const one = `{"a": {"command": "node"}}`
	got, list := find(t, map[string]string{
		".mcp.json":               "// ours\n{\"mcpServers\": /* two, */ {\n\"http://a\": {\"command\": \"node\",},\n\"b\": {\"command\": \"node\"}, }, }",
		".vscode/mcp.json":        `{"servers": ` + one + `}`,
		"x/.gemini/settings.json": `{"mcp": {"allowed": ["a"]}, "mcpServers": ` + one + `}`,
		".zed/settings.json":      `{"context_servers": ` + one + `}`,
		"opencode.json":           `{"mcp": ` + one + `}`,
		".codex/config.toml":      "model = \"gpt-6.3-astra\"\n\n[mcp_servers.a]\ncommand = \"node\"\n",
		"app/settings.json":       `{"servers": ` + one + `}`,
	})
	got = slices.DeleteFunc(got, func(line string) bool { return !strings.HasPrefix(line, "tool server") })
	want := []string{
		"tool server a starts node .codex/config.toml:3 .vscode/mcp.json:1 .zed/settings.json:1 opencode.json:1 x/.gemini/settings.json:1",
		"tool server b starts node .mcp.json:4", "tool server one with an unusual name starts node .mcp.json:3",
	}
	if !slices.Equal(got, want) || len(list.Problems) != 0 {
		t.Errorf("got %q, %q", got, list.Problems)
	}
}

// What was not read must not look like a project without AI.
func TestWhatCouldNotBeSearched(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	large := strings.Repeat("x = 1\n", maxFile/6+1)
	for name, text := range map[string]string{
		".mcp.json": `{"mcpServers": ` + secret, "a/.mcp.json": `{"mcpServers": {"a": {}, "a": {}}}`, ".codex/config.toml": "[mcp_servers", "opencode.json": large, "large.py": large,
	} {
		path := filepath.Join(dir, name)
		if err := errors.Join(os.MkdirAll(filepath.Dir(path), 0o750), os.WriteFile(path, []byte(text), 0o600)); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("large.py", filepath.Join(dir, "link.py")); err != nil {
		t.Skip(err) // Windows without the right to make links
	}
	list, err := Find(dir, nil)
	want := []string{
		".codex/config.toml: it could not be read as TOML", ".mcp.json: it could not be read as JSON", "a/.mcp.json: it could not be read as JSON",
		"opencode.json: larger than 2 MB, the limit for such a file",
	}
	if slices.Sort(list.Problems); err != nil || !slices.Equal(list.Problems, want) {
		t.Errorf("problems: %q, %v", list.Problems, err)
	}
	if len(list.Notices) != 2 || list.Notices[0].Detail != "large.py" || list.Notices[1].Detail != "link.py" {
		t.Errorf("notices: %+v", list.Notices)
	}
	if _, err := Find(filepath.Join(dir, "missing"), nil); err == nil {
		t.Error("a missing folder has no AI")
	}
}

func TestALongListEnds(t *testing.T) {
	t.Parallel()
	var text strings.Builder
	for i := range maxUses + 10 {
		fmt.Fprintf(&text, "'gpt-%d'\n", i)
	}
	if _, list := find(t, map[string]string{"a.py": text.String()}); len(list.Uses) != maxUses || len(list.Notices) != 1 {
		t.Errorf("%d uses, %+v", len(list.Uses), list.Notices)
	}
}

func TestTheCatalog(t *testing.T) {
	t.Parallel()
	seen := map[string]string{}
	for _, one := range catalog {
		if len(one.marks)+len(one.packages) == 0 {
			t.Errorf("nothing gives %s away", one.name)
		}
		for _, name := range slices.Concat(one.marks, one.packages) {
			if other := seen[name]; other != "" {
				t.Errorf("%s belongs to %s and %s", name, other, one.name)
			}
			seen[name] = one.name
		}
	}
}

func FuzzSearch(f *testing.F) {
	f.Add(".mcp.json", []byte(`{"mcpServers": {"a": {"command": "npx", "args": ["-y", "x@1.2.3"]}, }, /* x */ "servers": {"b": {"url": "https://a.b"}}} // y`))
	f.Add(".codex/config.toml", []byte("[mcp_servers.a]\ncommand = \"uvx\"\nargs = [\"--from\", \"a==1.2.3\"]"))
	f.Add("a.ipynb", []byte("{\"source\": [\"import openai\\n\"]}"))
	f.Add("a.ts", []byte("import x from 'openai'\nconst model = \"gpt-6\""))
	f.Fuzz(func(t *testing.T, name string, data []byte) {
		check := func(use Use, at int) {
			for _, text := range []string{use.Name, use.Detail} {
				if len(text) > 400 || strings.ContainsAny(text, "\n\r\x1b<>`") {
					t.Errorf("%q is in the list", text)
				}
			}
			if at < 0 || at > len(data) {
				t.Errorf("%s is at %d of %d", use.Name, at, len(data))
			}
		}
		if read := serversIn(name); read != nil {
			all, _ := read(data)
			for _, one := range all {
				check(one.use(), one.line)
			}
		}
		for _, one := range hits(name, data) {
			check(one.use, one.at)
		}
		if clean := plainJSON(data); len(clean) != len(data) {
			t.Errorf("%d letters became %d", len(data), len(clean))
		}
	})
}
