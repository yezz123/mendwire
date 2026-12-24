package inventory

import (
	"net/url"
	"strings"
	"testing"

	"github.com/yezz123/mendwire/internal/model"
)

func releases(components []model.Component) string {
	names := make([]string, len(components))
	for i, component := range components {
		names[i] = component.Name + "@" + component.Version
	}
	return strings.Join(names, " ")
}

// What is behind the address gets installed, whatever name and version stand
// next to it.
func TestTheAddressDecidesWhichReleaseCounts(t *testing.T) {
	t.Parallel()
	lockfiles := []struct{ name, file, text string }{
		{"npm", "package-lock.json", `{"packages":{"node_modules/left":{"version":"2.0.0","resolved":"ADDRESS"}}}`},
		{"npm, lockfile version 1", "package-lock.json", `{"dependencies":{"left":{"version":"2.0.0","resolved":"ADDRESS"}}}`},
		{"classic Yarn", "yarn.lock", "left@^2.0.0:\n  version \"2.0.0\"\n  resolved \"ADDRESS\"\n"},
		{"a later Yarn", "yarn.lock", "\"left@npm:^2.0.0\":\n  version: 2.0.0\n  resolution: \"left@npm:2.0.0::__archiveUrl=ESCAPED\"\n"},
		{"Bun", "bun.lock", `{"packages":{"left":["left@2.0.0","ADDRESS",{},"sha512-a"]}}`},
		{"pnpm", "pnpm-lock.yaml", "packages:\n  left@2.0.0:\n    resolution: {integrity: sha512-a, tarball: \"ADDRESS\"}\n"},
		{"pnpm, an address as the key", "pnpm-lock.yaml", "packages:\n  left@https://example.com/left.tgz:\n    resolution: {tarball: \"ADDRESS\"}\n    version: 2.0.0\n"},
	}
	tests := []struct{ name, address, want string }{
		{"another version", "https://registry.npmjs.org/left/-/left-1.0.0.tgz", "left@1.0.0"},
		{"another package", "https://registry.npmjs.org/right/-/right-1.0.0.tgz", "right@1.0.0"},
		{"a scope", "https://registry.npmjs.org/@acme/left/-/left-1.0.0-rc.1.tgz", "@acme/left@1.0.0-rc.1"},
		{"an escaped scope", "https://registry.npmjs.org/@acme%2fleft/-/left-1.0.0.tgz", "@acme/left@1.0.0"},
		{"a registry in a folder", "https://npm.example.com/all/left/-/left-1.0.0.tgz", "left@1.0.0"},
		{"a scope that stands there twice", "https://npm.example.com/all/@acme/left/-/@acme/left-1.0.0.tgz", "@acme/left@1.0.0"},
		{"other versions behind it", "https://registry.npmjs.org/left/-/left-1.0.0.tgz?a=/-/left-2.0.0.tgz#/-/left-2.0.0.tgz", "left@1.0.0"},
		{"a detour", "https://registry.npmjs.org/left/-/@acme/../left-1.0.0.tgz", "left@1.0.0"},
		{"an empty user", "https://@registry.npmjs.org/left/-/left-1.0.0.tgz", "left@1.0.0"},
		// These do not say which release they are.
		{"GitHub Packages", "https://npm.pkg.github.com/download/@acme/left/1.0.0/0a1b2c", "left@2.0.0"},
		{"a Git repository", "git+ssh://git@github.com/acme/left.git#0a1b2c", "left@2.0.0"},
		{"a file of the project", "file:archives/left-1.0.0.tgz", "left@2.0.0"},
		{"the file of another package", "https://registry.npmjs.org/left/-/right-1.0.0.tgz", "left@2.0.0"},
		{"a version in an old form", "https://registry.npmjs.org/left/-/left-1.0.0rc1.tgz", "left@2.0.0"},
		{"a broken address", "https://registry.npmjs.org/%zz/left/-/left-1.0.0.tgz", "left@2.0.0"},
		{"no address", "", "left@2.0.0"},
	}
	for _, lockfile := range lockfiles {
		for _, tt := range tests {
			t.Run(lockfile.name+", "+tt.name, func(t *testing.T) {
				t.Parallel()
				replacer := strings.NewReplacer("ADDRESS", tt.address, "ESCAPED", url.QueryEscape(tt.address))
				result := readOne(t, lockfile.file, replacer.Replace(lockfile.text))
				if got := releases(result.Components); got != tt.want || len(result.Problems) != 0 {
					t.Errorf("got %q, want %q, problems = %q", got, tt.want, result.Problems)
				}
			})
		}
	}
}

func TestReleasesInOtherPlacesOfALockfile(t *testing.T) {
	t.Parallel()
	const address = "https://registry.npmjs.org/left/-/left-1.0.0.tgz"
	tests := []struct{ name, file, text, want string }{
		{"npm, no version", "package-lock.json", `{"packages":{"node_modules/left":{"resolved":"` + address + `"}}}`, "left@1.0.0"},
		{"npm, an address as the version", "package-lock.json", `{"dependencies":{"left":{"version":"` + address + `"}}}`, "left@1.0.0"},
		{"npm, a package inside another one", "package-lock.json", `{"dependencies":{"left":{"version":"2.0.0","resolved":false}}}`, "left@2.0.0"},
		{"Bun, an address as the version", "bun.lock", `{"packages":{"left":["left@` + address + `",{}]}}`, "left@1.0.0"},
		{"Yarn, another version", "yarn.lock", "\"left@npm:^2.0.0\":\n  version: 2.0.0\n  resolution: \"left@npm:1.0.0\"\n", "left@1.0.0"},
		{"Yarn, another package", "yarn.lock", "\"left@npm:^2.0.0\":\n  version: 2.0.0\n  resolution: \"@acme/right@npm:1.0.0\"\n", "@acme/right@1.0.0"},
		{"Yarn, an address", "yarn.lock", "\"left@npm:^2.0.0\":\n  version: 2.0.0\n  resolution: \"left@" + address + "\"\n", "left@1.0.0"},
		{"Yarn, no release", "yarn.lock", "\"left@npm:^2.0.0\":\n  version: 2.0.0\n  resolution: \"right@npm:latest\"\n", "left@2.0.0"},
		{"Yarn, a patch", "yarn.lock", "\"left@patch:left@npm%3A2.0.0#./left.patch\":\n  version: 2.0.0\n" +
			"  resolution: \"left@patch:left@npm%3A2.0.0#./left.patch::version=2.0.0&hash=0a1b2c\"\n", "left@2.0.0"},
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
