package inventory

import (
	"strings"
	"testing"
)

// Poetry and PDM install the file at an address, whatever name and version stand
// next to it.
func TestTheFileOfAPythonPackageCounts(t *testing.T) {
	t.Parallel()
	const folder = "https://files.pythonhosted.org/packages/a2/38/0a1b/"
	lockfiles := []struct{ name, file, text string }{
		{"Poetry", "poetry.lock", "[[package]]\nname = \"idna\"\nversion = \"3.10\"\n[package.source]\ntype = \"url\"\nurl = \"ADDRESS\"\n"},
		{"PDM", "pdm.lock", "[[package]]\nname = \"idna\"\nversion = \"3.10\"\nurl = \"ADDRESS\"\n"},
		{"PDM, addresses of all files", "pdm.lock", "[[package]]\nname = \"idna\"\nversion = \"3.10\"\nfiles = [{url = \"ADDRESS\", hash = \"sha256:0a1b\"}]\n"},
		{"Pipenv", "Pipfile.lock", `{"default":{"idna":{"version":"==3.10","file":"ADDRESS"}}}`},
	}
	tests := []struct{ name, address, want string }{
		{"a wheel", folder + "idna-2.10-py2.py3-none-any.whl", "idna@2.10"},
		{"a wheel with a build number", folder + "idna-2.10-1-py3-none-any.whl", "idna@2.10"},
		{"a source archive", folder + "idna-2.10.tar.gz", "idna@2.10"},
		{"the wheel of another package", folder + "Jinja2-2.10-py2.py3-none-any.whl", "jinja2@2.10"},
		{"another package with the same version", folder + "Jinja2-3.10-py2.py3-none-any.whl", "jinja2@3.10"},
		{"a hash behind the file", folder + "idna-2.10-py3-none-any.whl#sha256=0a1b", "idna@2.10"},
		{"an escaped version", folder + "idna-2.10%2Blocal-py3-none-any.whl", "idna@2.10+local"},
		{"the same version, written in another way", folder + "idna-3.010-py3-none-any.whl", "idna@3.10"},
		// These do not say which release they are.
		{"an archive of something else", "https://example.com/tool-2.10.zip", "idna@3.10"},
		{"a wheel without a version", folder + "idna-latest-py3-none-any.whl", "idna@3.10"},
		{"a Git repository", "https://github.com/kjd/idna.git", "idna@3.10"},
		{"a broken address", "https://example.com/%zz/idna-2.10-py3-none-any.whl", "idna@3.10"},
		{"no address", "", "idna@3.10"},
	}
	for _, lockfile := range lockfiles {
		for _, tt := range tests {
			t.Run(lockfile.name+", "+tt.name, func(t *testing.T) {
				t.Parallel()
				result := readOne(t, lockfile.file, strings.ReplaceAll(lockfile.text, "ADDRESS", tt.address))
				if got := releases(result.Components); got != tt.want || len(result.Problems) != 0 {
					t.Errorf("got %q, want %q, problems = %q", got, tt.want, result.Problems)
				}
			})
		}
	}
}

func TestPythonFilesInOtherPlacesOfALockfile(t *testing.T) {
	t.Parallel()
	const begin = "[[package]]\nname = \"idna\"\nversion = \"3.10\"\n"
	tests := []struct{ name, file, text, want string }{
		{"PDM, a file of the project", "pdm.lock", begin + "path = \"./dist/idna-2.10-py3-none-any.whl\"\n", "idna@2.10"},
		{
			"PDM, files of two versions", "pdm.lock",
			begin + "files = [{url = \"https://example.com/idna-2.10.tar.gz\"}, {url = \"https://example.com/idna-3.10-py3-none-any.whl\"}, " +
				"{url = \"https://example.com/idna-2.10-py3-none-any.whl\"}]\n",
			"idna@2.10 idna@3.10",
		},
		{"Poetry, names of files", "poetry.lock", begin + "files = [{file = \"idna-2.10.tar.gz\", hash = \"sha256:0a1b\"}]\n", "idna@3.10"},
		{"Pipenv, no version", "Pipfile.lock", `{"default":{"idna":{"file":"https://example.com/idna-2.10-py3-none-any.whl"}}}`, "idna@2.10"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			result := readOne(t, tt.file, tt.text)
			if got := releases(result.Components); got != tt.want || len(result.Problems) != 0 {
				t.Errorf("got %q, want %q, problems = %q", got, tt.want, result.Problems)
			}
		})
	}
}
