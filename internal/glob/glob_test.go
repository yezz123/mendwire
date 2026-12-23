package glob

import (
	"slices"
	"testing"
)

func TestMatch(t *testing.T) {
	t.Parallel()
	tests := []struct {
		pattern, name string
		want          bool
	}{
		{"examples", "examples/uv.lock", true},
		{"examples/**", "examples/a/b/uv.lock", true},
		{"examples", "docs/examples/uv.lock", false},
		{"**/testdata", "internal/x/testdata/uv.lock", true},
		{"**/testdata", "testdata/uv.lock", true},
		{"*.lock", "uv.lock", true},
		{"*.lock", "sub/uv.lock", false},
		{"@acme/*", "@acme/ui", true},
		{"@acme/*", "@acme-labs/ui", false},
		{"a.b", "axb", false},
		{"v?.lock", "v1.lock", true},
		{"v?.lock", "v12.lock", false},
		{"v?.lock", "v/.lock", false},
		{".github/**", ".github/workflows/a\nb.yml", true}, // Git allows a line break in a name
		{"**/.env", "a\nb/.env", true},
		{"a\xff", "a\xff", false}, // not valid UTF-8
	}
	for _, tt := range slices.Concat(tests, tests) { // the second time, each pattern is known
		if got := Match(tt.pattern, tt.name); got != tt.want {
			t.Errorf("Match(%q, %q) = %v, want %v", tt.pattern, tt.name, got, tt.want)
		}
	}
}
