package inventory

import (
	"cmp"
	"encoding/binary"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/yezz123/mendwire/internal/model"
)

func writeFile(t *testing.T, dir, name, text string) {
	t.Helper()
	full := filepath.Join(dir, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

// emptyProject opens a folder without any file.
func emptyProject(tb testing.TB) *os.Root {
	tb.Helper()
	root, err := os.OpenRoot(tb.TempDir())
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { _ = root.Close() })
	return root
}

// lock takes away the right to read a file or a folder. It skips the test for a
// user who can read everything.
func lock(t *testing.T, name string) {
	t.Helper()
	if err := os.Chmod(name, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(name, 0o755) })
	if file, err := os.Open(name); err == nil {
		file.Close()
		t.Skip("this user reads everything")
	}
}

// describe renders components as "name@version", with "~" marking floating
// ones and ":line" added when the line is known.
func describe(components []model.Component) []string {
	var out []string
	for _, component := range components {
		text := component.String()
		if component.Floating {
			text = "~" + text
		}
		if component.Line > 0 {
			text += ":" + string(rune('0'+component.Line/10)) + string(rune('0'+component.Line%10))
		}
		out = append(out, text)
	}
	slices.Sort(out)
	return out
}

func TestParsersReadEveryFormat(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, file, text string
		want             []string
	}{
		{
			"npm lockfile v3", "package-lock.json",
			`{"lockfileVersion":3,"packages":{
				"":{"name":"app","version":"1.0.0"},
				"packages/ui":{"version":"2.0.0"},
				"node_modules/ui":{"resolved":"packages/ui","link":true},
				"node_modules/next":{"version":"16.0.1"},
				"node_modules/next/node_modules/@swc/core":{"version":"1.2.3"},
				"node_modules/alias":{"name":"real","version":"3.0.0"},
				"node_modules/equal":{"version":"= 4.0.0"},
				"node_modules/git":{"version":"git+ssh://example.test/x.git"}}}`,
			[]string{"@swc/core@1.2.3", "equal@4.0.0", "next@16.0.1", "real@3.0.0"},
		},
		{
			"npm lockfile v1", "package-lock.json",
			`{"lockfileVersion":1,"dependencies":{"a":{"version":"1.0.0","dependencies":{"b":{"version":"2.0.0"}}},"x":{"version":"npm:@s/real@4.0.0"}}}`,
			[]string{"@s/real@4.0.0", "a@1.0.0", "b@2.0.0"},
		},
		{
			"pnpm 9", "pnpm-lock.yaml",
			"lockfileVersion: '9.0'\npackages:\n  '@babel/core@7.1.0':\n    resolution: {integrity: x}\n  next@16.0.1:\n    resolution: {integrity: x}\n",
			[]string{"@babel/core@7.1.0", "next@16.0.1"},
		},
		{
			"pnpm with two documents", "pnpm-lock.yaml",
			"---\nlockfileVersion: '9.0'\npackages:\n  pnpm@12.30.1:\n    resolution: {integrity: x}\n---\nlockfileVersion: '9.0'\npackages:\n  next@16.0.1:\n    resolution: {integrity: x}\n",
			[]string{"next@16.0.1", "pnpm@12.30.1"},
		},
		{
			"pnpm 6 and 5", "pnpm-lock.yaml",
			"packages:\n  /@babel/core@7.1.0(react@19.0.0):\n    dev: true\n  /old/1.2.3_peer@1.0.0:\n    dev: true\n",
			[]string{"@babel/core@7.1.0", "old@1.2.3"},
		},
		{
			"pnpm with another registry", "pnpm-lock.yaml",
			"packages:\n  registry.npmmirror.com/lodash/4.17.20: {}\n  registry.npmmirror.com/@babel/core/7.1.0_react@19.0.0: {}\n  10.0.0.5/chai/5.0.0_ab12: {}\n  localhost+4873/semver@7.5.1-rc.1(react@19.0.0): {}\n  npm.example.test/@acme/db/1.0.0-beta.1_react@19.0.0: {}\n",
			[]string{"@acme/db@1.0.0-beta.1", "@babel/core@7.1.0", "chai@5.0.0", "lodash@4.17.20", "semver@7.5.1-rc.1"},
		},
		{
			"pnpm with addresses, which can hold a password", "pnpm-lock.yaml",
			"packages:\n  a@https://ci:word@git.example.test/a/archive/1.2.3.tar.gz: {}\n  b@http://ci:word@10.0.0.5/b.tgz: {}\n  '@git.example.test/archive/1.2.3.tar.gz': {}\n  c@file:../libs/1.2.3: {}\n  file:libs/d-1.2.3.tgz: {}\n  e@runtime:24.4.1: {}\n",
			nil,
		},
		{
			"yarn classic", "yarn.lock",
			"# yarn lockfile v1\n\n\"@babel/core@^7.0.0\", \"@babel/core@^7.1.0\":\n  version \"7.1.0\"\n  resolved \"x\"\n\nalias@npm:real@^1.0.0:\n  version \"1.5.0\"\n",
			[]string{"@babel/core@7.1.0:04", "real@1.5.0:08"},
		},
		{
			"yarn berry", "yarn.lock",
			"__metadata:\n  version: 8\n\n\"app@workspace:.\":\n  version: 0.0.0-use.local\n  resolution: \"app@workspace:.\"\n\n\"next@npm:^16.0.0\":\n  version: 16.0.1\n  resolution: \"next@npm:16.0.1\"\n",
			[]string{"next@16.0.1:09"},
		},
		{
			"yarn classic, with folders of the project", "yarn.lock",
			"\"a@file:pkg/a\":\n  version \"1.0.0\"\n\nb@./pkg/b:\n  version \"1.0.0\"\n\n\"c@link:../c\":\n  version \"0.0.0\"\n  uid \"\"\n\n\"d@file:pkg/d-1.0.0.tgz\":\n  version \"1.0.0\"\n",
			[]string{"d@1.0.0:12"},
		},
		{
			"yarn berry, with folders of the project", "yarn.lock",
			"__metadata:\n  version: 8\n\n\"a@link:../a::locator=x%40workspace%3A.\":\n  version: 0.0.0-use.local\n\n\"b@portal:../b::locator=x%40workspace%3A.\":\n  version: 0.0.0-use.local\n\n\"c@file:./c::locator=x%40workspace%3A.\":\n  version: 1.0.0\n\n\"d@file:./d.tar.gz::locator=x%40workspace%3A.\":\n  version: 1.0.0\n",
			[]string{"d@1.0.0:14"},
		},
		{
			"bun", "bun.lock",
			"{\n  \"lockfileVersion\": 1,\n  \"packages\": {\n    \"next\": [\"next@16.0.1\", \"\", {}, \"sha,}\"],\n    \"@a/b\": [\"@a/b@1.0.0\"],\n    \"ui\": [\"ui@workspace:packages/ui\"],\n  },\n}\n",
			[]string{"@a/b@1.0.0", "next@16.0.1"},
		},
		{
			"bun, with packages from an address", "bun.lock",
			"{\n  \"packages\": {\n    \"a\": [\"a@http://ci:word@10.0.0.5/a.tgz\", {}],\n    \"b\": [\"b@git+ssh://git@10.0.0.5/b.git#1\", {}],\n    \"@c/d\": [\"@c/d@1.0.0\"],\n  },\n}\n",
			[]string{"@c/d@1.0.0"},
		},
		{
			"uv", "uv.lock",
			"[[package]]\nname = \"app\"\nversion = \"1.0\"\nsource = { editable = \".\" }\n\n[[package]]\nname = \"pillow\"\nversion = \"11.3.0\"\nsource = { registry = \"x\" }\n\n[[package]]\nname = \"pillow\"\nversion = \"12.2.0\"\nsource = { registry = \"x\" }\n",
			[]string{"pillow@11.3.0", "pillow@12.2.0"},
		},
		{
			"poetry", "poetry.lock",
			"[[package]]\nname = \"Foo_Bar\"\nversion = \"1.2\"\n\n[[package]]\nname = \"own\"\nversion = \"0.1.0\"\n\n[package.source]\ntype = \"directory\"\nurl = \"../own\"\n\n[[package]]\nname = \"vendored\"\nversion = \"2.0\"\n\n[package.source]\ntype = \"file\"\nurl = \"wheels/vendored-2.0-py3-none-any.whl\"\n",
			[]string{"foo-bar@1.2", "vendored@2.0"},
		},
		{
			"pdm", "pdm.lock",
			"[[package]]\nname = \"requests\"\nversion = \"2.32.5\"\n\n[[package]]\nname = \"own\"\nversion = \"0.1.0\"\npath = \"./own\"\n\n[[package]]\nname = \"vendored\"\nversion = \"2.0\"\npath = \"./wheels/vendored-2.0.tar.gz\"\n",
			[]string{"requests@2.32.5", "vendored@2.0"},
		},
		{
			"pipenv", "Pipfile.lock",
			`{"_meta":{"hash":{"sha256":"x"},"pipfile-spec":6,"sources":[{"name":"pypi"}]},
				"default":{"requests":{"version":"==2.32.5"},"own":{"editable":true,"path":"."}},
				"develop":{"pytest":{"version":"==8.4.2"}},
				"docs":{"mkdocs":{"version":"==1.6.1"}}}`,
			[]string{"mkdocs@1.6.1", "pytest@8.4.2", "requests@2.32.5"},
		},
		{
			"requirements", "requirements-dev.txt",
			"# tools\n-r base.txt\nPillow==11.3.0 \\\n    --hash=sha256:abc\nuvicorn[standard]==0.30.0 ; python_version > '3.9'  # web\nrequests>=2\nflask==3.*\npkg @ https://example.test/x.whl\nidna==3.10\t# why\nnumpy==2.0.0 -C url=https://example.test\nlxml==${LXML}\njinja2==3.${MINOR}\ntool===latest\nzipp==v3.21.0\n",
			[]string{"idna@3.10:09", "numpy@2.0.0:10", "pillow@11.3.0:03", "uvicorn@0.30.0:05", "zipp@3.21.0:14", "~flask:07", "~jinja2:12", "~lxml:11", "~pkg:08", "~requests:06", "~tool:13"},
		},
		{
			"requirements with the line ends of Python", "requirements.txt",
			"# a\vb==1.0\n# a\fc==1.0\n# a\rd==1.0\n# a\x1ce==1.0\x1df==1.0\x1eg==1.0\n# a\u0085h==1.0\u2028i==1.0\u2029j==1.0\r\nk==1.0\r\n",
			[]string{"b@1.0:01", "c@1.0:02", "d@1.0:03", "e@1.0:04", "f@1.0:04", "g@1.0:04", "h@1.0:05", "i@1.0:05", "j@1.0:05", "k@1.0:06"},
		},
		{
			"requirements over several lines", "requirements.txt",
			"django \\\r\n  ==4.2.0\nre\\\nquests==2.0.0\\\n# a note \\\nnumpy==2.0.0 \\\n    --hash=sha256:aa \\\n    --hash=sha256:bb\nflask==3.0.0 \\",
			[]string{"django@4.2.0:01", "flask@3.0.0:09", "numpy@2.0.0:06", "requests@2.0.0:03"},
		},
		{"prose in a folder of requirements", "requirements/scope.txt", "The system must start in 2 s.\nsrc/app\nuser stories, 3rd draft\n", nil},
		{
			"go modules", "go.mod",
			"module x\n\ngo 1.27.0\n\ntoolchain go1.27.1\n\nrequire (\n\texample.test/a v1.2.3\n\texample.test/b v1.0.0\n\texample.test/c v1.0.0 // indirect\n)\n\nreplace example.test/b => ../b\n\nreplace example.test/c => example.test/fork v1.9.0\n",
			[]string{"example.test/a@1.2.3:08", "example.test/fork@1.9.0:10", "go@1.27.1:05"},
		},
		{"go directive is a minimum", "go.mod", "module x\n\ngo 1.27.0\n", []string{"~go@1.27.0:03"}},
		{"cargo", "Cargo.lock", "[[package]]\nname = \"app\"\nversion = \"0.1.0\"\n\n[[package]]\nname = \"serde\"\nversion = \"1.0.1\"\nsource = \"registry+x\"\n", []string{"serde@1.0.1"}},
		{"bundler", "Gemfile.lock", "PATH\n  remote: .\n  specs:\n    app (1.0)\n\nGEM\n  remote: x\n  specs:\n    nokogiri (1.18.0-x86_64-linux)\n      racc (~> 1.4)\n    racc (1.8.1)\n", []string{"nokogiri@1.18.0:09", "racc@1.8.1:11"}},
		{
			"composer", "composer.lock",
			`{"packages":[{"name":"a/b","version":"v1.2.0","dist":{"type":"zip"}},{"name":"x/own","version":"1.0.0","dist":{"type":"path","url":"packages/own"}}],"packages-dev":[{"name":"c/d","version":"dev-main"}]}`,
			[]string{"a/b@1.2.0"},
		},
		{"nvmrc", ".nvmrc", "v26.14.0\n", []string{"node@26.14.0:01"}},
		{"nvmrc major", ".nvmrc", "26\n", []string{"~node@26:01"}},
		{"nvmrc alias", ".nvmrc", "# Iron\n\nlts/iron\nlts/-1\n", []string{"~node:03", "~node:04"}},
		{
			"python version", ".python-version",
			"3.13.1/envs/app\ncpython-3.12.3-macos-aarch64-none\npypy3.10-7.3.12\nminiconda3-4.7.12\nenv2\n",
			[]string{"python@3.12.3:02", "python@3.13.1:01", "~python:03", "~python:04", "~python:05"},
		},
		{
			"ruby version", ".ruby-version", "ruby-3.4.1@app\njruby-9.4.5.0\n3.5.0-preview1\n3.5.0-dev\n",
			[]string{"ruby@3.4.1:01", "ruby@3.5.0-dev:04", "ruby@3.5.0-preview1:03", "~ruby:02"},
		},
		{"names that people write", ".ruby-version", "Ruby-3.4.1\nruby 3.4.2\n", []string{"ruby@3.4.1:01", "ruby@3.4.2:02"}},
		{"java version", ".java-version", "17.0.7\nopenjdk64-17.0.2\ngraalvm64-22.3.0\nsapmachine-jre-17.0.3\n", []string{"java@17.0.2:02", "java@17.0.3:04", "java@17.0.7:01", "~java:03"}},
		{"go version", ".go-version", "go1.27.1\n", []string{"go@1.27.1:01"}},
		{
			"tool versions", ".tool-versions",
			"nodejs 26.14.0\nterraform 1.0.0\npython\t3.13.1 3.12.5 system # main\nruby latest\nphp\njava temurin-21.0.5+11.0.LTS\njava zulu-21.38.21\njava temurin-jre-21.0.4+7.0.LTS\n",
			[]string{"java@21.0.4:08", "java@21.0.5:06", "node@26.14.0:01", "python@3.12.5:03", "python@3.13.1:03", "~java:07", "~python:03", "~ruby:04"},
		},
		{
			"compose", "compose.yaml",
			"services:\n  db:\n    image: postgres:17.2-alpine\n  cache:\n    image: ${REGISTRY:-docker.io}/library/redis:7\n  proxy:\n    image: ${REGISTRY}/nginx:1.30.0\n  app:\n    build: .\n",
			[]string{"nginx@1.30.0:07", "postgresql@17.2:03", "~redis@7:05"},
		},
		{
			"compose with variables that have to be set", "compose.yaml",
			"services:\n  a:\n    image: node:26.14.0-${VARIANT:?set it}\n  b:\n    image: \"redis:${REDIS:?set it, such as 8.2.0}\"\n",
			[]string{"node@26.14.0:03", "~redis:05"},
		},
		{
			"compose names the line of each service", "compose.yaml",
			"# we moved off redis:8.2.0\nservices:\n  a:\n    image: redis:8.2.0-alpine\n  b:\n    image: redis:8.2.0\n  c:\n    image: &cache redis:8.2.0\n  d:\n    image: *cache\n",
			[]string{"redis@8.2.0:04", "redis@8.2.0:06", "redis@8.2.0:08", "redis@8.2.0:08"},
		},
		{
			"compose with Windows line ends", "compose.yaml",
			"# ours\r\n# and theirs\r\nservices:\r\n  web:\r\n    image: node:26.14.0-alpine\r\n",
			[]string{"node@26.14.0:05"},
		},
		{
			"compose with several documents", "compose.yaml",
			"%YAML 1.2\n---\nservices:\n  a:\n    image: node:26.14.0\n--- # more\nservices:\n  b:\n    image: redis:8.2.0\n---\n",
			[]string{"node@26.14.0:05", "redis@8.2.0:09"},
		},
		{
			"compose with keys that are also merged in", "compose.yaml",
			"x-base: &base\n  image: redis:8.2.0\n  restart: always\nx-web: &web !!map\n  image: node:26.14.0\nservices:\n  a:\n    <<: *base\n    restart: \"no\"\n  b:\n    image: postgres:17.2\n    <<: *base\n  c:\n    <<: [*web, *base]\n  d: {\"<<\": *base, \"image\": \"golang:1.27.1\"}\n",
			[]string{"go@1.27.1:15", "node@26.14.0:05", "postgresql@17.2:11", "redis@8.2.0:02"},
		},
		{
			"compose with services that are merged in", "compose.yaml",
			"x-old: &services\n  a:\n    image: &cache redis:8.2.0\n  b:\n    image: node:26.14.0\nservices:\n  <<: *services\n  a:\n    image: golang:1.27.1\n  c:\n    image: *cache\nx-cache: &cache postgres:17.2\n",
			[]string{"go@1.27.1:09", "node@26.14.0:05", "redis@8.2.0:03"},
		},
	}
	root := emptyProject(t)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			components, err := parserFor(tt.file, root, Options{})(tt.file, []byte(tt.text))
			if err != nil {
				t.Fatal(err)
			}
			if got := describe(components); !slices.Equal(got, tt.want) {
				t.Errorf("got  %v\nwant %v", got, tt.want)
			}
		})
	}
}

// Bundler reads all of these, though it writes none of them.
func TestNoGemIsLeftOutWithoutAWord(t *testing.T) {
	t.Parallel()
	for _, blank := range []string{"", "\r", "\t", "\v", "  "} {
		components, err := parseGemfileLock("Gemfile.lock", []byte("GEM\n  specs:\n"+blank+"\n    rack (2.0.0)\n"))
		if err != nil || len(components) != 1 || components[0].Version != "2.0.0" {
			t.Errorf("after a line with %q: %+v, %v", blank, components, err)
		}
	}
	for _, line := range []string{
		"    rack (2.0.0)!", "    rack (2.0.0) sha256=ab", "    rack ( 2.0.0)", "    rack",
		"<<<<<<< HEAD", "=======", ">>>>>>> main", "gem", "rack (2.0.0)",
	} {
		text := "GEM\n  specs:\n" + line + "\n    puma (5.0.0)\n"
		if components, err := parseGemfileLock("Gemfile.lock", []byte(text)); err == nil || !strings.HasPrefix(err.Error(), "line 3: ") {
			t.Errorf("%q: %+v, %v", line, components, err)
		}
	}
	for _, section := range []string{"GIT", "PLUGIN SOURCE", "RUBY VERSION\r", "A NEW ONE"} {
		text := section + "\n  specs:\n    own (1.0.0)\n\nGEM\n  specs:\n    puma (5.0.0)\n"
		if components, err := parseGemfileLock("Gemfile.lock", []byte(text)); err != nil || !slices.Equal(describe(components), []string{"puma@5.0.0:07"}) {
			t.Errorf("%q: %v, %v", section, describe(components), err)
		}
	}
}

func TestUvLockScopes(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, lock string
		want       []string
	}{
		{
			"project",
			`[[package]]
name = "app"
source = { editable = "." }
dependencies = [
    { name = "fastapi", version = "0.128.8", marker = "python_full_version < '3.10'" },
    { name = "pyjwt", extra = ["crypto"] },
    { name = "shared" },
]

[package.optional-dependencies]
cache = [{ name = "redis" }]

[package.dev-dependencies]
docs = [{ name = "mkdocs" }]
test = [
    { name = "fastapi", version = "0.138.0", marker = "python_full_version >= '3.10'" },
    { name = "pyjwt", extra = ["docs"] },
    { name = "pytest" },
]

[[package]]
name = "fastapi"
version = "0.128.8"
source = { registry = "x" }
dependencies = [{ name = "starlette" }]

[[package]]
name = "fastapi"
version = "0.138.0"
source = { registry = "x" }
dependencies = [{ name = "anyio" }]

[[package]]
name = "pyjwt"
version = "2.10.1"
source = { registry = "x" }

[package.optional-dependencies]
crypto = [{ name = "cryptography" }]
docs = [{ name = "sphinx" }]

[[package]]
name = "shared"
source = { directory = "../shared" }
dependencies = [{ name = "idna" }]

[[package]]
name = "mkdocs"
version = "1.6.1"
source = { registry = "x" }
dependencies = [{ name = "starlette" }]

[[package]]
name = "anyio"
version = "4.8.0"
source = { registry = "x" }

[[package]]
name = "cryptography"
version = "46.0.7"
source = { registry = "x" }

[[package]]
name = "idna"
version = "3.10"
source = { registry = "x" }

[[package]]
name = "pytest"
version = "8.4.2"
source = { registry = "x" }

[[package]]
name = "redis"
version = "6.0.0"
source = { registry = "x" }

[[package]]
name = "sphinx"
version = "8.0.0"
source = { registry = "x" }

[[package]]
name = "starlette"
version = "0.49.3"
source = { registry = "x" }

[[package]]
name = "orphan"
version = "1.0.0"
source = { registry = "x" }
`,
			[]string{
				"anyio@4.8.0 development", "cryptography@46.0.7 runtime", "fastapi@0.128.8 runtime",
				"fastapi@0.138.0 development", "idna@3.10 runtime", "mkdocs@1.6.1 development",
				"orphan@1.0.0 ?", "pyjwt@2.10.1 runtime", "pytest@8.4.2 development",
				"redis@6.0.0 runtime", "sphinx@8.0.0 development", "starlette@0.49.3 runtime",
			},
		},
		{
			"workspace",
			`[manifest]
members = ["api", "worker"]

[[package]]
name = "api"
source = { editable = "packages/api" }
dependencies = [{ name = "httpx" }]

[[package]]
name = "worker"
source = { virtual = "packages/worker" }

[package.dev-dependencies]
dev = [{ name = "pytest" }]

[[package]]
name = "scripts"
source = { editable = "." }
dependencies = [{ name = "black" }]

[[package]]
name = "httpx"
version = "0.28.1"
source = { registry = "x" }

[[package]]
name = "pytest"
version = "8.4.2"
source = { registry = "x" }

[[package]]
name = "black"
version = "25.1.0"
source = { registry = "x" }
`,
			[]string{"black@25.1.0 ?", "httpx@0.28.1 runtime", "pytest@8.4.2 development"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			components, err := uvLock(nil)("uv.lock", []byte(tt.lock))
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, component := range components {
				got = append(got, component.String()+" "+cmp.Or(string(component.Scope), "?"))
			}
			slices.Sort(got)
			if !slices.Equal(got, tt.want) {
				t.Errorf("got  %v\nwant %v", got, tt.want)
			}
		})
	}
}

func TestProjectFindsFilesByTheirPath(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	var want []string
	for name, known := range map[string]bool{
		"Dockerfile": true, "Dockerfile.dev": true, "Dockerfile-dev": true, "Dockerfile_dev": true, "Dockerfile-php8.3": true, "api.Dockerfile": true,
		"api-dockerfile": true, "Containerfile": true, "dockerfile.go": true,
		"docker.go": false, "Dockerfiles": false, "Dockerfile.dockerignore": false, "dockerfile_test.go": false, "dockerfile-lint.yml": false,
		"requirements.txt": true, "Requirements-dev.txt": true, "dev-requirements.txt": true, "test_requirements.txt": true,
		"requirements3.txt": true, "dev-requirements-linux.txt": true, "api/constraints.txt": true, "requirements/base.txt": true, "api/requirements/ci/lint.txt": true,
		"notes.txt": false, "myrequirements.txt": false, "requirements/README.md": false,
		"compose.yaml": true, "compose.prod.yml": true, "docker-compose.yml": true, "docker-compose-dev.yaml": true, "docker-compose_ci.yml": true,
		"composer.yaml": false, "compose.json": false, "my-compose.yaml": false,
	} {
		writeFile(t, dir, name, "# nothing\n")
		if known {
			want = append(want, name)
		}
	}
	result, err := Project(dir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(want)
	if got := slices.Sorted(slices.Values(result.Files)); !slices.Equal(got, want) {
		t.Errorf("got  %q\nwant %q", got, want)
	}
}

func TestProjectReadsEveryEncoding(t *testing.T) {
	t.Parallel()
	utf16With := func(order binary.AppendByteOrder) func(string) string {
		return func(text string) string {
			var data []byte
			for _, unit := range utf16.Encode([]rune("\ufeff" + text)) {
				data = order.AppendUint16(data, unit)
			}
			return string(data)
		}
	}
	encodings := map[string]func(string) string{
		"UTF-8":                        func(text string) string { return text },
		"UTF-8 with a byte order mark": func(text string) string { return "\ufeff" + text },
		"UTF-16, little endian":        utf16With(binary.LittleEndian), // "pip freeze >" in PowerShell
		"UTF-16, big endian":           utf16With(binary.BigEndian),
	}
	want := []string{"a@1.0.0", "b@2.0.0", "c@3.0.0", "d@4.0.0:03", "django@4.2.0:01", "go@1.27.1:01", "nginx@1.30.0:03", "node@20.0.0:01", "ruby@3.4.1:01"}
	for name, encode := range encodings {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			for file, text := range map[string]string{
				"requirements.txt":  "django==4.2.0\r\n# Zoë\r\n",
				"Dockerfile":        "FROM node:20.0.0\n",
				".tool-versions":    "ruby 3.4.1\n",
				".go-version":       "1.27.1\n",
				"compose.yaml":      "services:\n  web:\n    image: nginx:1.30.0\n",
				"package-lock.json": `{"packages":{"node_modules/a":{"version":"1.0.0"}}}`,
				"pnpm-lock.yaml":    "packages:\n  b@2.0.0: {}\n",
				"poetry.lock":       "[[package]]\nname = \"c\"\nversion = \"3.0.0\"\n",
				"yarn.lock":         "# yarn lockfile v1\nd@^4.0.0:\n  version \"4.0.0\"\n",
			} {
				writeFile(t, dir, file, encode(text))
			}
			result, err := Project(dir, Options{})
			if err != nil {
				t.Fatal(err)
			}
			if got := describe(result.Components); len(result.Problems) != 0 || !slices.Equal(got, want) {
				t.Errorf("got  %v %v\nwant %v", got, result.Problems, want)
			}
		})
	}
}

// Package managers ignore a name that is written in another way. If it counted
// here, one more entry could hide a package.
func TestOnlyTheExactNamesCount(t *testing.T) {
	t.Parallel()
	// Many tables, because it was chance which of two such names counted in TOML.
	tables := func(more string) string {
		return strings.Repeat("[[package]]\nname = \"ui\"\nversion = \"1.0.0\"\n"+more+"\n\n", 20)
	}
	for name, tt := range map[string]struct{ file, text, want string }{
		"npm, everything": {"package-lock.json", `{"packages": {"node_modules/ui": {"version": "1.0.0"}}, "Packages": null}`, "ui@1.0.0"},
		"npm, a version":  {"package-lock.json", `{"packages": {"node_modules/ui": {"version": "1.0.0", "Version": "2.0.0"}}}`, "ui@1.0.0"},
		"npm, a link":     {"package-lock.json", `{"packages": {"node_modules/ui": {"version": "1.0.0", "LINK": true}}}`, "ui@1.0.0"},
		"npm 6":           {"package-lock.json", `{"dependencies": {"ui": {"version": "1.0.0"}}, "Dependencies": null}`, "ui@1.0.0"},
		"Bun":             {"bun.lock", `{"packages": {"ui": ["ui@1.0.0", "", {}, "sha512-a"]}, "Packages": null}`, "ui@1.0.0"},
		"Composer":        {"composer.lock", `{"packages": [{"name": "acme/ui", "version": "1.0.0"}], "Packages": []}`, "acme/ui@1.0.0"},
		"Pipenv":          {"Pipfile.lock", `{"default": {"ui": {"version": "==1.0.0", "Version": "==2.0.0"}}}`, "ui@1.0.0"},
		"Cargo":           {"Cargo.lock", tables("source = \"registry+https://github.com/rust-lang/crates.io-index\"\nVersion = \"2.0.0\""), "ui@1.0.0"},
		"uv":              {"uv.lock", tables("source = {registry = \"https://pypi.org/simple\"}\nNAME = \"other\""), "ui@1.0.0"},
		"Poetry":          {"poetry.lock", tables("Version = \"2.0.0\""), "ui@1.0.0"},
		"PDM":             {"pdm.lock", tables("Path = \"./ui\""), "ui@1.0.0"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			writeFile(t, dir, tt.file, tt.text)
			result, err := Project(dir, Options{})
			if err != nil {
				t.Fatal(err)
			}
			if got := describe(result.Components); len(result.Problems) != 0 || !slices.Equal(got, []string{tt.want}) {
				t.Errorf("got %v %v, want %s", got, result.Problems, tt.want)
			}
		})
	}
}

func TestRequirementsIncludeOtherLists(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeFile(t, dir, "requirements.txt", "-r deps/web.txt # why\na==1.0\n  --requirement=dev.txt\n-rold/list.txt\n")
	writeFile(t, dir, "deps/web.txt", "-c \"limits.in\"\n-r web.txt\n-r ../requirements.txt\nb==1.0\n")
	writeFile(t, dir, "deps/limits.in", "c==1.0\n")
	writeFile(t, dir, "dev.txt", "d==1.0\n--retries 3\n")
	writeFile(t, dir, "old/list.txt", "e==1.0\n")
	writeFile(t, dir, "notes.txt", "f==1.0\n")
	writeFile(t, dir, "far/requirements.txt", "-c https://user:secret@example.test/limits.txt\n-r ../../other/list.txt\n-r ../dev.txt\n")
	result, err := Project(dir, Options{Exclude: []string{"old"}})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"a@1.0:02", "b@1.0:04", "c@1.0:01", "d@1.0:01"}
	if got := describe(result.Components); !slices.Equal(got, want) || len(result.Problems) != 0 {
		t.Errorf("got %v %v, want %v", got, result.Problems, want)
	}
	missing := model.Notice{
		Title: "Included requirements were not checked", Detail: "far/requirements.txt includes a list that is no file of the project.", Path: "far/requirements.txt",
	}
	if !reflect.DeepEqual(result.Notices, []model.Notice{missing}) {
		t.Errorf("notices = %+v", result.Notices)
	}
}

func TestProjectReportsWhatItCouldNotCheck(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeFile(t, dir, "web/package-lock.json", "{ truncated")
	writeFile(t, dir, "tool/package.json", `{"dependencies": {"x": "1"}}`)
	writeFile(t, dir, "mono/pnpm-lock.yaml", "packages: {}\n")
	writeFile(t, dir, "mono/apps/site/package.json", `{"dependencies": {"x": "1"}}`)
	writeFile(t, dir, "requirements.txt", "requests\nflask>=3\n")
	writeFile(t, dir, "Dockerfile", "FROM node:26\nFROM python:3.14.1\nFROM redis\nFROM nginx:alpine\n")
	writeFile(t, dir, ".nvmrc", "lts/iron\n")
	writeFile(t, dir, "go.mod", "module example.test/x\n\ngo 1.27.0\n")
	writeFile(t, dir, "node_modules/x/package-lock.json", "{ ignored")
	writeFile(t, dir, "examples/uv.lock", "not toml [")
	writeFile(t, dir, "api/Dockerfile", "FROM node:26.14.0\nFROM --platform=linux/amd64\n")
	writeFile(t, dir, "data/uv.lock", "")
	if err := os.Truncate(filepath.Join(dir, "data/uv.lock"), maxFileSize+1); err != nil {
		t.Fatal(err)
	}

	result, err := Project(dir, Options{Exclude: []string{"examples"}})
	if err != nil {
		t.Fatal(err)
	}
	problems := []string{"api/Dockerfile: line 2: FROM names no image", "data/uv.lock: larger than 64 MB, the limit for such a file", "web/package-lock.json: "}
	if !slices.EqualFunc(result.Problems, problems, strings.HasPrefix) {
		t.Errorf("problems = %q, want %q", result.Problems, problems)
	}
	var details []string
	for _, notice := range result.Notices {
		details = append(details, notice.Detail)
	}
	want := []string{
		"tool/package.json has no lockfile, so its dependencies were not checked.",
		".nvmrc leaves 1 without an exact version, so they were not checked.",
		"Dockerfile leaves 3 without an exact version, so they were not checked.",
		"requirements.txt leaves 2 without an exact version, so they were not checked.",
	}
	if !slices.Equal(details, want) {
		t.Errorf("got  %q\nwant %q", details, want)
	}
}

func TestProjectReportsManifestsWithoutLockfile(t *testing.T) {
	t.Parallel()
	const compiled = "alphapkg==1.2.3\n    # via app (pyproject.toml)\n"
	for _, tt := range []struct {
		name     string
		manifest string
		text     string
		others   map[string]string
		want     bool
	}{
		{name: "npm", manifest: "package.json", text: `{"dependencies": {"x": "1"}}`, want: true},
		{name: "npm, for development", manifest: "package.json", text: `{"devDependencies": {"x": "1"}}`, want: true},
		{name: "npm, for the program that uses it", manifest: "package.json", text: `{"peerDependencies": {"x": "1"}}`, want: true},
		{name: "npm settings", manifest: "package.json", text: `{"private": true, "type": "module", "dependencies": {}}`},
		{name: "npm, not readable", manifest: "package.json", text: `{"private": true,`, want: true},
		{name: "npm, in another form", manifest: "package.json", text: `{"dependencies": "x"}`, want: true},
		{name: "python", manifest: "pyproject.toml", text: "[project]\nname = \"x\"\ndependencies = [\"django==4.2.0\"]\n", want: true},
		{name: "python extra", manifest: "pyproject.toml", text: "[project.optional-dependencies]\nweb = [\"django\"]\n", want: true},
		{name: "python group", manifest: "pyproject.toml", text: "[dependency-groups]\nempty = []\ndev = [\"pytest\"]\n", want: true},
		{name: "python settings", manifest: "pyproject.toml", text: "[project]\ndependencies = []\n\n[dependency-groups]\ndev = []\n\n[tool.ruff]\nline-length = 100\n"},
		{name: "python, not readable", manifest: "pyproject.toml", text: "[project", want: true},
		{name: "poetry", manifest: "pyproject.toml", text: "[tool.poetry.dependencies]\npython = \"^3.12\"\ndjango = \"^4\"\n", want: true},
		{name: "poetry group", manifest: "pyproject.toml", text: "[tool.poetry.group.dev.dependencies]\npytest = \"*\"\n", want: true},
		{name: "poetry with only the language", manifest: "pyproject.toml", text: "[tool.poetry.dependencies]\npython = \"^3.12\"\n"},
		{name: "older poetry", manifest: "pyproject.toml", text: "[tool.poetry.dev-dependencies]\npytest = \"*\"\n", want: true},
		{name: "older pdm", manifest: "pyproject.toml", text: "[tool.pdm.dev-dependencies]\ntest = [\"pytest\"]\n", want: true},
		{name: "older uv", manifest: "pyproject.toml", text: "[tool.uv]\ndev-dependencies = [\"pytest\"]\n", want: true},
		{
			name: "python with a lockfile further up", manifest: "api/pyproject.toml", text: "[project]\ndependencies = [\"django\"]\n",
			others: map[string]string{"uv.lock": "version = 1\n"},
		},
		{
			name: "compiled requirements", manifest: "api/pyproject.toml", text: "[project]\ndependencies = [\"alphapkg\"]\n",
			others: map[string]string{"api/requirements.txt": compiled},
		},
		{
			name: "compiled requirements in a folder", manifest: "pyproject.toml", text: "[project]\ndependencies = [\"alphapkg\"]\n",
			others: map[string]string{"requirements/main.txt": "#    uv pip compile pyproject.toml -o requirements/main.txt\nalphapkg==1.2.3\n"},
		},
		{
			name: "compiled requirements of another project", manifest: "pyproject.toml", text: "[project]\ndependencies = [\"alphapkg\"]\n",
			others: map[string]string{"api/requirements.txt": compiled}, want: true,
		},
		{
			name: "written requirements", manifest: "pyproject.toml", text: "[project]\ndependencies = [\"alphapkg\"]\n",
			others: map[string]string{"requirements.txt": "# More are in pyproject.toml.\nbetapkg==2.0.0\n"}, want: true,
		},
		{name: "cargo", manifest: "Cargo.toml", text: "[target.'cfg(windows)'.build-dependencies]\nx = \"1\"\n", want: true},
		{name: "cargo without dependencies", manifest: "Cargo.toml", text: "[package]\nname = \"x\"\n\n[dependencies]\n"},
		{name: "composer", manifest: "composer.json", text: `{"require": {"php": ">=8.2"}, "require-dev": {"x/y": "^1"}}`, want: true},
		{name: "composer with only the language and its extensions", manifest: "composer.json", text: `{"require": {"php": ">=8.2", "ext-json": "*"}, "require-dev": {"ext-xdebug": "*"}}`},
		{name: "bundler", manifest: "Gemfile", text: "gem \"x\"\n", want: true},
		{name: "pipenv", manifest: "Pipfile", text: "[packages]\nx = \"*\"\n", want: true},
		{name: "setuptools", manifest: "setup.py", text: "setup(name=\"x\", install_requires=[\n    \"django>=3\",\n])\n", want: true},
		{name: "setuptools, from a variable", manifest: "setup.py", text: "setup(\n    extras_require = extras,\n)\n", want: true},
		{name: "setuptools without packages", manifest: "setup.py", text: "# install_requires=[\"django\"]\nsetup(name=\"x\", install_requires=[ ], extras_require={})\n"},
		{name: "setuptools, pinned", manifest: "setup.py", text: "setup(install_requires=[\"django\"])\n", others: map[string]string{"requirements.txt": "django==4.2.0\n"}},
		{name: "setup.cfg", manifest: "setup.cfg", text: "[options]\ninstall_requires =\n    django>=3\n", want: true},
		{name: "setup.cfg, an extra", manifest: "setup.cfg", text: "[options.extras_require]\ntest = pytest\n", want: true},
		{name: "setup.cfg, settings", manifest: "setup.cfg", text: "[metadata]\nname = x\n\n[flake8]\nmax-line-length = 100\n"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			writeFile(t, dir, tt.manifest, tt.text)
			for name, text := range tt.others {
				writeFile(t, dir, name, text)
			}
			result, err := Project(dir, Options{})
			if err != nil {
				t.Fatal(err)
			}
			reported := slices.ContainsFunc(result.Notices, func(notice model.Notice) bool {
				return notice.Path == tt.manifest && notice.Title == "Dependencies are not locked"
			})
			if reported != tt.want {
				t.Errorf("reported = %v, want %v", reported, tt.want)
			}
		})
	}
}

// Without its name in manifests, a new lockfile would be read, and Mendwire would
// still say that the project has none.
func TestEveryLockfileBelongsToAManifest(t *testing.T) {
	t.Parallel()
	for name := range parsersByName {
		if strings.HasPrefix(name, ".") || name == "go.mod" { // versions of runtimes, and a list that pins by itself
			continue
		}
		pins := func(m manifest) bool { return slices.Contains(m.lockfiles, name) }
		if !slices.ContainsFunc(slices.Collect(maps.Values(manifests)), pins) {
			t.Errorf("no manifest names %s as its lockfile", name)
		}
	}
}

// Since version 1.17, Go lists all packages that only other packages need.
func TestProjectReportsWhatAnOldGoModLeavesOut(t *testing.T) {
	t.Parallel()
	const require = "require example.test/a v1.0.0\n"
	for _, tt := range []struct {
		name, lines string
		want        bool
	}{
		{"before 1.17", "go 1.16\n" + require, true},
		{"no go line", require, true},
		{"since 1.17", "go 1.17\n" + require, false},
		{"a release candidate", "go 1.21rc2\n" + require, false},
		{"no dependencies", "go 1.13\n", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			writeFile(t, dir, "go.mod", "module x\n"+tt.lines)
			result, err := Project(dir, Options{})
			if err != nil {
				t.Fatal(err)
			}
			reported := slices.ContainsFunc(result.Notices, func(notice model.Notice) bool {
				return notice.Path == "go.mod" && notice.Title == "Some indirect dependencies were not checked"
			})
			if reported != tt.want {
				t.Errorf("reported = %v, want %v", reported, tt.want)
			}
		})
	}
}

// Each line of a file that people write is changed on its own, so none may get
// lost. A lockfile is changed as a whole.
func TestProjectKeepsEveryPlaceToUpdate(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeFile(t, dir, "Dockerfile", "FROM node:26.14.0 AS build\nRUN make\nFROM node:26.14.0-slim\n")
	writeFile(t, dir, "yarn.lock", "a@^1, a@^1.1:\n  version \"1.2.0\"\n\n\"a@npm:a@^1\":\n  version \"1.2.0\"\n")
	result, err := Project(dir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := describe(result.Components), []string{"a@1.2.0:02", "node@26.14.0:01", "node@26.14.0:03"}; !slices.Equal(got, want) {
		t.Errorf("got  %v\nwant %v", got, want)
	}
}

// A link can lead outside the project. Not following it is no reason to stay
// silent about the packages behind it.
func TestProjectDoesNotFollowLinks(t *testing.T) {
	t.Parallel()
	outside, dir := t.TempDir(), t.TempDir()
	writeFile(t, outside, ".nvmrc", "26.14.0")
	writeFile(t, dir, "locks/web.json", `{"packages": {"node_modules/a": {"version": "1.0.0"}}}`)
	writeFile(t, dir, "package.json", `{"dependencies": {"a": "^1"}}`)
	for name, target := range map[string]string{".nvmrc": filepath.Join(outside, ".nvmrc"), "package-lock.json": "locks/web.json", "notes.txt": "locks/web.json"} {
		if err := os.Symlink(target, filepath.Join(dir, name)); err != nil {
			t.Skip(err)
		}
	}
	result, err := Project(dir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Components) != 0 || len(result.Files) != 0 {
		t.Errorf("read %v through a link", result.Components)
	}
	want := []model.Notice{
		{Title: "A link was not followed", Detail: ".nvmrc is no regular file, so it was not checked.", Path: ".nvmrc"},
		{Title: "A link was not followed", Detail: "package-lock.json is no regular file, so it was not checked.", Path: "package-lock.json"},
	}
	if !reflect.DeepEqual(result.Notices, want) {
		t.Errorf("notices = %+v", result.Notices)
	}
}

func FuzzParsersDoNotPanic(f *testing.F) {
	names := []string{
		"yarn.lock", "bun.lock", "requirements.txt", "Dockerfile", "Gemfile.lock", ".tool-versions", "pnpm-lock.yaml", "go.mod", "uv.lock",
		"package-lock.json", "poetry.lock", "Pipfile.lock", "Cargo.lock", "composer.lock", "compose.yaml", ".ruby-version",
	}
	f.Add(uint8(0), "\"a@^1\":\n  version \"1.0\"\n")
	f.Add(uint8(0), "? \"a@npm:^1, a@npm:^2\"\n:\n  version: 1.0.0\n")
	f.Add(uint8(0), "a@^1:\n  version \"1.0\"\n:\n  version \"2.0\"\n")
	f.Add(uint8(0), "a@^1:\n  version \"1.0\"\nunknown\n")
	f.Add(uint8(0), "a@^1\n  version \"1.0\"\n? b@^2")
	f.Add(uint8(3), "FROM a:${B:-1}\\\nRUN <<E\n")
	f.Add(uint8(3), "# escape=`\nARG A=1 B=\"2 $A\"\nFROM --platform=x node:${A:-${B}} AS c\nARG A\nENV NODE_VERSION $A.0.0\nONBUILD COPY --from=redis:8 a `\n b\nRUN --mount=type=bind,from=c <<-E <<'F'\nx\n\tE\nF\n")
	f.Add(uint8(8), "[[package]]\nname = \"a\"\nsource = { virtual = \".\" }\ndependencies = [{ name = \"b\" }]\n\n[[package]]\nname = \"b\"\nversion = \"1\"\ndependencies = [{ name = \"b\", extra = [\"x\"] }]\n")
	f.Add(uint8(6), "---\npackages:\n  a@1.0.0: {}\n---\nimporters:\n  .:\n    devDependencies:\n      b: {version: 1.0.0}\npackages:\n  b@1.0.0: {}\nsnapshots:\n  b@1.0.0: {}\n")
	f.Add(uint8(6), "---\n---\npackages:\n  a@1.0.0: {}\n")
	f.Add(uint8(6), "packages:\n  b@1.0.0: {}\n---\n# comment\n---\n--- {}\n...\n%YAML 1.2\n---\npackages:\n  a@1.0.0: {}\n")
	f.Add(uint8(9), `{"packages": {"node_modules/a": {"version": "1.0.0", "dev": true}}, "dependencies": {"b": {"version": "npm:c@1.0.0"}}}`)
	f.Add(uint8(10), "[[package]]\nname = \"a\"\nversion = \"1\"\ngroups = [\"main\"]\n[package.source]\ntype = \"directory\"\n")
	f.Add(uint8(11), `{"_meta": {}, "default": {"a": {"version": "==1.0"}}}`)
	f.Add(uint8(12), "[[package]]\nname = \"a\"\nversion = \"1.0.0\"\nsource = \"registry+x\"\n")
	f.Add(uint8(13), `{"packages": [{"name": "a/b", "version": "v1.0", "dist": {"type": "zip"}}], "packages-dev": null}`)
	f.Add(uint8(14), "services:\n  a:\n    image: &x node:26\n  b: {image: *x}\n")
	f.Add(uint8(15), "ruby-3.4.1@a\njruby-9.4\n\n3.5.0-preview1 # b\n")
	root := emptyProject(f)
	f.Fuzz(func(_ *testing.T, choice uint8, text string) {
		name := names[int(choice)%len(names)]
		_, _ = parserFor(name, root, Options{})(name, []byte(text))
	})
}
