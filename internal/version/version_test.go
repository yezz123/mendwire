package version

import (
	"strings"
	"testing"
)

func TestCompareOrdersVersions(t *testing.T) {
	t.Parallel()
	// Every list is strictly increasing, so each pair checks both directions.
	lists := map[string][]string{
		"semver":  {"1.0.0-alpha.1", "1.0.0-beta.2", "1.0.0-rc.1", "1.0.0", "1.0.1", "1.2.0", "1.10.0", "2.0.0"},
		"canary":  {"16.0.0-canary.3", "16.0.0-canary.12", "16.0.0", "16.0.1"},
		"python":  {"1.0.dev1", "1.0a1", "1.0b2", "1.0rc1", "1.0", "1.0.post1", "1.1", "1!0.1"},
		"lengths": {"2rc1", "2.0", "2.post2", "2.0.1rc1", "2.0.1"},
		"php":     {"8.4.0alpha1", "8.4.0RC1", "8.4.0", "8.4.29"},
		"go":      {"1.23.5", "1.24.0-0", "1.24rc1", "1.24.0-rc.2", "1.24", "1.24.1"},
		"commits": {"1.2.3", "1.2.4-0.20260101120000-abcdefabcdef", "1.2.4-0.20261201120000-1234567890ab", "1.2.4-1", "1.2.4-2", "1.2.4-rc.1", "1.2.4"},
		"tagless": {"0.0.0-0", "0", "0.0.0-20220314234659-1baeb1ce4c0b", "0.0.1", "1.0.0-20201130134442-10cb98267c6c", "1.0.0"},
		"openssh": {"10.6", "10.6p1", "10.6p2", "10.7p1"},
		"openssl": {"1.0.2z", "1.0.2za", "1.1.1", "1.1.1a", "1.1.1o", "1.1.1p", "1.1.1q", "1.1.1r", "1.1.1w", "1.1.2"},
		"alpine":  {"3.3.0-r0", "3.3.3-r0", "3.3.3-r2", "3.3.3-r10"},
		"debian":  {"3.0.11-1~deb12u1", "3.0.11-1~deb12u2", "3.0.12-1", "1:1.0-1"},
		"dates":   {"20240101", "20261201"},
	}
	for name, list := range lists {
		for i := range list {
			for j := range list {
				want := min(1, max(-1, i-j))
				if got := Compare(list[i], list[j]); got != want {
					t.Errorf("%s: Compare(%q, %q) = %d, want %d", name, list[i], list[j], got, want)
				}
			}
		}
	}
}

func TestCompareTreatsEquivalentFormsAsEqual(t *testing.T) {
	t.Parallel()
	for _, pair := range [][2]string{{"1.0", "1.0.0"}, {"v1.2.3", "1.2.3"}, {"1.0.0+build.5", "1.0.0"}, {"1.01", "1.1"}, {"1.0-rc1", "1.0rc1"}, {"1.24rc1", "1.24.0-rc.1"}} {
		if got := Compare(pair[0], pair[1]); got != 0 {
			t.Errorf("Compare(%q, %q) = %d, want 0", pair[0], pair[1], got)
		}
	}
}

// A lockfile can hold any version. If each number led back to the start of this
// one, the test would not end.
func TestCompareReadsALongVersionOnce(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("1", 1<<19) + ".1.1" + strings.Repeat("-1", 1<<19)
	if got := Compare(long, long+"2"); got != -1 {
		t.Errorf("got %d, want -1", got)
	}
}

func FuzzCompareIsAntisymmetric(f *testing.F) {
	f.Add("1.0.0-rc.1", "1.0")
	f.Add("1!2.0", "10.6p2")
	f.Fuzz(func(t *testing.T, a, b string) {
		if Compare(a, b) != -Compare(b, a) {
			t.Errorf("Compare(%q, %q) is not antisymmetric", a, b)
		}
		if Compare(a, a) != 0 {
			t.Errorf("Compare(%q, itself) != 0", a)
		}
	})
}
