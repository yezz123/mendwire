package version

import (
	"testing"

	"github.com/yezz123/mendwire/internal/model"
)

func TestOrderOfLinuxPackages(t *testing.T) {
	t.Parallel()
	compare := Order(model.KindOS)
	// Every list is strictly increasing, so each pair checks both directions.
	for name, list := range map[string][]string{
		"security updates": {"2.36-9", "2.36-9+deb12u1", "2.36-9+deb12u3", "2.36-9+deb12u10", "2.36-10"},
		"backports":        {"3.0.11-1~deb12u1", "3.0.11-1~deb12u2", "3.0.11-1", "3.0.12-1", "1:1.0-1"},
		"repacked source":  {"2.5.0-1", "2.5.0+dfsg-1", "2.5.0+dfsg-1.1", "2.5.0+dfsg-2", "2.5.1-1"},
		"revisions":        {"1.2", "1.2-1", "1.2-5", "1.2.3-1"},
		"Debian's policy":  {"~~", "~~a", "~", "", "a"},
		"Ubuntu":           {"7.81.0-1", "7.81.0-1ubuntu1", "7.81.0-1ubuntu1.9", "7.81.0-1ubuntu1.16", "7.81.0-2"},
		"Alpine letters":   {"1.1.1-r0", "1.1.1a-r0", "1.1.1o-r0", "1.1.1p-r0", "1.1.1p-r1", "1.1.1p-r10", "1.1.1.1-r0"},
		"Alpine suffixes":  {"9.0_alpha1-r0", "9.0_rc1-r0", "9.0-r0", "9.0_git20260101-r0", "9.0_p1-r1", "9.0_p1-r2", "9.0a-r0", "9.0.1-r0"},
	} {
		for i := range list {
			for j := range list {
				want := min(1, max(-1, i-j))
				if got := compare(list[i], list[j]); got != want {
					t.Errorf("%s: compare(%q, %q) = %d, want %d", name, list[i], list[j], got, want)
				}
			}
		}
	}
}
