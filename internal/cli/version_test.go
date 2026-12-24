package cli

import "testing"

// It changes the version of this build, so nothing may run next to it.
func TestVersion(t *testing.T) {
	before := version
	t.Cleanup(func() { version = before })
	for given, want := range map[string]string{
		"v0.2.0": "0.2.0", // a tag
		"0.2.0":  "0.2.0",
		"main":   "main",
		"vendor": "vendor",
		"8f3c1d2a5b7e9f0c1d2a3b4c5d6e7f8091a2b3c4": "8f3c1d2a5b7e9f0c1d2a3b4c5d6e7f8091a2b3c4",
	} {
		version = given
		if got := Version(); got != want {
			t.Errorf("%s is version %q, want %q", given, got, want)
		}
	}
}
