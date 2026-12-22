package version

import (
	"slices"
	"testing"
)

func TestCompareOrdersVersions(t *testing.T) {
	t.Parallel()
	// Every list is strictly increasing, so each pair checks both directions.
	lists := map[string][]string{
		"semver":  {"1.0.0-alpha.1", "1.0.0-beta.2", "1.0.0-rc.1", "1.0.0", "1.0.1", "1.2.0", "1.10.0", "2.0.0"},
		"canary":  {"16.0.0-canary.3", "16.0.0-canary.12", "16.0.0", "16.0.1"},
		"python":  {"1.0.dev1", "1.0a1", "1.0b2", "1.0rc1", "1.0", "1.0.post1", "1.1", "1!0.1"},
		"php":     {"8.4.0alpha1", "8.4.0RC1", "8.4.0", "8.4.29"},
		"openssh": {"10.6", "10.6p1", "10.6p2", "10.7p1"},
		"openssl": {"1.1.1", "1.1.1a", "1.1.1w", "1.1.2"},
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
	for _, pair := range [][2]string{{"1.0", "1.0.0"}, {"v1.2.3", "1.2.3"}, {"1.0.0+build.5", "1.0.0"}, {"1.01", "1.1"}, {"1.0-rc1", "1.0rc1"}} {
		if got := Compare(pair[0], pair[1]); got != 0 {
			t.Errorf("Compare(%q, %q) = %d, want 0", pair[0], pair[1], got)
		}
	}
}

func TestParseRanges(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, text string
		inside     []string
		outside    []string
	}{
		{"bounded", ">= 19.0.0, < 19.0.9", []string{"19.0.0", "19.0.8"}, []string{"18.9.9", "19.0.9"}},
		{"alternatives", "< 1.2 || >= 2.0, < 2.1", []string{"0.1", "2.0.5"}, []string{"1.2", "2.1"}},
		{"spans separated by commas", ">= 1.0, < 1.2, >= 2.0, < 2.1", []string{"1.1", "2.0"}, []string{"1.5", "2.1"}},
		{"no spaces", ">=1.0 <1.2", []string{"1.1"}, []string{"0.9", "1.2"}},
		{"inclusive end", "<= 3.4", []string{"3.4"}, []string{"3.4.1"}},
		{"exclusive start", "> 1.0, <= 1.2", []string{"1.1", "1.2"}, []string{"1.0", "1.3"}},
		{"hyphen span", "16.0.0 - 16.4.0", []string{"16.0.0", "16.4.0"}, []string{"16.4.1"}},
		{"version list", "19.0.0, 19.0.1, 19.1.0", []string{"19.0.1", "19.1.0"}, []string{"19.0.2"}},
		{"release line", "16.x, 1.9.x", []string{"16.0.0", "16.9.2", "1.9.4"}, []string{"15.9.9", "17.0.0", "1.10.0"}},
		{"everything", "*", []string{"0.0.1", "99"}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ranges, err := ParseRanges(tt.text)
			if err != nil {
				t.Fatal(err)
			}
			for _, value := range tt.inside {
				if _, ok := ranges.Affected(value); !ok {
					t.Errorf("%s should be affected by %q", value, tt.text)
				}
			}
			for _, value := range tt.outside {
				if _, ok := ranges.Affected(value); ok {
					t.Errorf("%s should not be affected by %q", value, tt.text)
				}
			}
		})
	}
}

func TestParseRangesRejectsProse(t *testing.T) {
	t.Parallel()
	for _, text := range []string{"", "1.2 and earlier", "versions before the fix", ">= 16.x"} {
		if ranges, err := ParseRanges(text); err == nil {
			t.Errorf("ParseRanges(%q) = %v, want an error", text, ranges)
		}
	}
}

// The ranges are the ones F5 published for nginx in CVE-2026-113425.
func TestAffectedIgnoresOpenRangeOnFixedLines(t *testing.T) {
	t.Parallel()
	nginx := Ranges{
		{Introduced: "1.31.0", Fixed: "1.31.9"},
		{Introduced: "1.30.0", Fixed: "1.30.7"},
		{Introduced: "0.5.33"},
	}
	for value, want := range map[string]bool{
		"1.31.8": true, "1.31.9": false,
		"1.30.0": true, "1.30.7": false, "1.30.8": false,
		"1.28.0": true, "0.5.0": false,
	} {
		if _, got := nginx.Affected(value); got != want {
			t.Errorf("Affected(%s) = %v, want %v", value, got, want)
		}
	}
}

func TestNearestFixStaysOnTheReleaseLine(t *testing.T) {
	t.Parallel()
	fixes := []string{"19.3.1", "19.0.9", "19.1.10", "19.2.9"}
	for value, want := range map[string]string{
		"19.0.3": "19.0.9", "19.1.2": "19.1.10", "19.3.0": "19.3.1", "18.2.0": "19.0.9", "19.3.1": "", "20.0.0": "",
	} {
		if got := NearestFix(value, fixes); got != want {
			t.Errorf("NearestFix(%s) = %q, want %q", value, got, want)
		}
	}
}

func TestParseList(t *testing.T) {
	t.Parallel()
	got := ParseList("v19.0.9, 19.1.10 || >=19.2.9 and later")
	if want := []string{"19.0.9", "19.1.10", "19.2.9"}; !slices.Equal(got, want) {
		t.Errorf("ParseList = %v, want %v", got, want)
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
