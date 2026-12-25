package inventory

import "testing"

func TestDeclares(t *testing.T) {
	t.Parallel()
	exclude := []string{"testdata", "legacy/**"}
	for file, want := range map[string]bool{
		"package-lock.json": true, "apps/shop/pnpm-lock.yaml": true, "go.mod": true, "Dockerfile": true, "compose.yaml": true, "uv.lock": true,
		"README.md": false, "main.go": false, "docs/go.mod.md": false, "": false,
		"testdata/go.mod": false, "web/testdata/go.mod": true, "legacy/go.mod": false,
	} {
		if got := Declares(file, exclude); got != want {
			t.Errorf("%q: %v", file, got)
		}
	}
}
