package inventory

import "testing"

func TestPDMGroup(t *testing.T) {
	t.Parallel()
	const manifest = `[project]
name = "app"
dependencies = ["Certifi>=2023 ; python_version > '3.9'", "both"]
[project.optional-dependencies]
My_Web = ["Jinja2[i18n]>=3.1", "both"]
[dependency-groups]
all = [{include-group = "Test_Tools"}]
Test_Tools = ["idna", "ms_pack.x @ https://example.test/x.whl"]
lint = ["ruff==0.1.0"]
unlocked = ["idna", "black"]
[tool.pdm.dev-dependencies]
old = ["-e file:///${PROJECT_ROOT}/sub#egg=sub", " urllib3 (>=2)"]
`
	const lock = "[metadata]\ngroups = [\"default\", \"all\", \"lint\", \"my-web\", \"old\", \"test-tools\"]\n"
	for name, want := range map[string]string{
		"certifi":    "", // the project itself asks for it
		"both":       "",
		"jinja2":     "My_Web",
		"idna":       "Test_Tools", // PDM refuses a group that only includes it, or that is not locked
		"ms-pack-x":  "Test_Tools",
		"ruff":       "lint",
		"urllib3":    "old",
		"black":      "",
		"markupsafe": "", // only another package brings it along
		"i18n":       "",
		"file":       "",
	} {
		if got := PDMGroup([]byte(manifest), []byte(lock), name); got != want {
			t.Errorf("%s: group = %q, want %q", name, got, want)
		}
	}
	if got := PDMGroup([]byte(manifest), nil, "black"); got != "unlocked" {
		t.Errorf("group = %q for a lockfile that names none", got)
	}
	for _, broken := range [][2]string{{"[", lock}, {manifest, "["}, {"[project]\ndependencies = 1", lock}, {"", ""}} {
		if got := PDMGroup([]byte(broken[0]), []byte(broken[1]), "ruff"); got != "" {
			t.Errorf("group = %q for %q", got, broken)
		}
	}
}
