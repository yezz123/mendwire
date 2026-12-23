package inventory

import (
	"slices"
	"testing"
)

func TestPnpmDirect(t *testing.T) {
	t.Parallel()
	const packages = "packages:\n  ui@1.0.0: {}\n  ui@2.0.0: {}\n"
	tests := []struct {
		name, text string
		want       []string
	}{
		{"version 9", "importers:\n  .:\n    dependencies:\n      ui: {specifier: ^1.0.0, version: 1.0.0}\n      other: {specifier: ^3.0.0, version: 3.0.0}\n" + packages, []string{"1.0.0"}},
		{"version 9 with a peer", "importers:\n  .:\n    devDependencies:\n      ui: {specifier: ^1.0.0, version: 1.0.0(react@19.0.0)(vue@3.5.0)}\n" + packages, []string{"1.0.0"}},
		{"version 6", "dependencies:\n  ui:\n    specifier: ^1.0.0\n    version: 1.0.0(react@19.0.0)\npackages:\n  /ui@1.0.0(react@19.0.0): {}\n", []string{"1.0.0"}},
		{"version 5", "specifiers:\n  ui: ^1.0.0\ndevDependencies:\n  ui: 1.0.0\npackages:\n  /ui/1.0.0: {}\n", []string{"1.0.0"}},
		{"version 5 with a peer", "optionalDependencies:\n  ui: 1.0.0-rc.1_react@19.0.0\npackages:\n  /ui/1.0.0-rc.1_react@19.0.0: {}\n", []string{"1.0.0-rc.1"}},
		{
			"a workspace",
			"importers:\n  a:\n    dependencies:\n      ui: {version: 10.0.0}\n  b:\n    optionalDependencies:\n      ui: {version: 9.0.0}\n  c:\n    devDependencies:\n      ui: {version: 10.0.0}\n",
			[]string{"9.0.0", "10.0.0"},
		},
		{
			"no versions",
			"importers:\n  a:\n    dependencies:\n      ui: {version: 'link:../my_ui'}\n  b:\n    dependencies:\n      ui: {version: other@1.0.0(react@19.0.0)}\n",
			[]string{"link:../my_ui", "other@1.0.0(react@19.0.0)"},
		},
		{"two documents", "importers:\n  .:\n    configDependencies: {}\n---\nimporters:\n  .:\n    dependencies:\n      ui: {version: 1.0.0}\n", []string{"1.0.0"}},
		{"only other packages use it", "importers:\n  .:\n    dependencies:\n      other: {version: 3.0.0}\n" + packages, nil},
		{"a broken file", "importers: [ui\n", nil},
		{"an empty file", "", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := PnpmDirect([]byte(tt.text), "ui"); !slices.Equal(got, tt.want) {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}
