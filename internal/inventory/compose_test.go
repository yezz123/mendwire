package inventory

import (
	"fmt"
	"strings"
	"testing"

	yamlparser "github.com/goccy/go-yaml/parser"
)

func TestComposeFilesWithAProblem(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct{ text, want string }{
		"a list of services":        {"services: [web]\n", "[1:11] sequence was used where mapping is expected"},
		"a service without a table": {"services:\n  web: node:26.14.0\n", "[2:8] string was used where mapping is expected"},
		"an image that is a table":  {"services:\n  web:\n    image: {name: node}\n", "cannot unmarshal map"},
		"a key that comes twice":    {"services:\n  web:\n    image: node:26.14.0\n    image: node:26\n", `"image" already defined`},
		"an unknown name":           {"services:\n  web:\n    <<: *base\n", "[3:9] alias"},
		"a service in itself":       {"services:\n  web: &web\n    <<: *web\n", "[3:9] alias"},
		"an image of unknown name":  {"services:\n  web:\n    image: *base\n", `could not find alias "base"`},
		"a second wrong document":   {"services:\n---\nservices: [web]\n", "[3:11] sequence was used where mapping is expected"},
		"an empty document":         {"services:\n---\n---\nservices:\n", "an empty document hides what follows it"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if images, err := composeImages([]byte(tt.text)); err == nil || !strings.HasPrefix(err.Error(), "invalid YAML: ") || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("got %v and %v, want an error with %q", images, err, tt.want)
			}
		})
	}
}

func TestComposeFilesWithoutImages(t *testing.T) {
	t.Parallel()
	for _, text := range []string{
		"", "# nothing\n", "---\n", "services:\n", "services:\n  web:\n", "services:\n  web:\n    image:\n",
	} {
		if components, err := parseCompose("compose.yaml", []byte(text)); err != nil || len(components) > 0 {
			t.Errorf("%q: got %v and %v", text, components, err)
		}
	}
}

func TestComposeServicesThatBuild(t *testing.T) {
	t.Parallel()
	for reference, want := range map[string]string{
		"${REGISTRY}/node:1.0.0": "", "node:${TAG}": "", "node:${TAG:-20.0.0}": "node@20.0.0:04", "node:20.0.0": "node@20.0.0:04",
	} {
		for _, build := range []string{"build: .", "build: {context: web}"} {
			components, err := parseCompose("compose.yaml", []byte("services:\n  web:\n    "+build+"\n    image: "+reference+"\n"))
			if got := strings.Join(describe(components), " "); err != nil || got != want {
				t.Errorf("%s with %q: got %q, want %q, error = %v", reference, build, got, want, err)
			}
		}
	}
}

// Every line merges in the one before it twice. Looking at each of them again
// would take years.
func TestComposeFileThatDoubles(t *testing.T) {
	t.Parallel()
	var text strings.Builder
	text.WriteString("x0: &x0 {image: node:26.14.0}\n")
	for i := range 60 {
		fmt.Fprintf(&text, "x%d: &x%d {<<: [*x%d, *x%d]}\n", i+1, i+1, i, i)
	}
	text.WriteString("services: {web: *x60}\n")
	file, err := yamlparser.ParseBytes([]byte(text.String()), 0)
	if err != nil {
		t.Fatal(err)
	}
	if images, err := serviceImages(file.Docs[0].Body); err != nil || len(images) != 1 || images[0].reference != "node:26.14.0" {
		t.Errorf("got %v and %v", images, err)
	}
}
