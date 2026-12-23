package version

import (
	"slices"
	"testing"

	"github.com/yezz123/mendwire/internal/model"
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
		"commits": {"1.2.3", "1.2.4-0.20260101120000-abcdefabcdef", "1.2.4-0.20261201120000-1234567890ab", "1.2.4-rc.1", "1.2.4", "1.2.4-1"},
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

func TestEndOfClosesALine(t *testing.T) {
	t.Parallel()
	for _, line := range []string{"1.9", "1.9.*", "1.9*", "1.9.x"} {
		end := EndOf(line)
		if !SameLine(end, "1.9", 2) || Compare(end, "1.9.20261223235959") <= 0 || Compare(end, "1.10.0-rc.1") >= 0 {
			t.Errorf("EndOf(%q) = %q", line, end)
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
		{"a full stop at the end", ">= 1.0, < 1.2.", []string{"1.0", "1.1"}, []string{"0.9", "1.2"}},
		{"alternatives", "< 1.2 || >= 2.0, < 2.1", []string{"0.1", "2.0.5"}, []string{"1.2", "2.1"}},
		{"spans separated by commas", ">= 1.0, < 1.2, >= 2.0, < 2.1", []string{"1.1", "2.0"}, []string{"1.5", "2.1"}},
		{"written backwards", "<=2.0.5,>2", []string{"2.0.1", "2.0.5"}, []string{"1.9", "2", "2.0.6"}},
		{"a second lower bound", ">= 1.0, < 3.0, >= 2.0", []string{"1.5", "2.5", "4.0"}, []string{"0.9"}},
		{"a second upper bound", "< 2.0, < 1.0", []string{"0.5", "1.5"}, []string{"2.0"}},
		{"semicolons and bare lower bounds", "< 6.28.0; 7.0.0 < 7.29.0; 8.0.0 < 8.9.0", []string{"6.0.0", "7.0.0", "8.8.9"}, []string{"6.28.0", "7.29.0", "8.9.0"}},
		{"other spellings", "≤ 12.2.0", []string{"12.2.0"}, []string{"12.2.1"}},
		{"reversed operator", "=< 5.8.1", []string{"5.8.1"}, []string{"5.8.2"}},
		{"list with a missing comma", "19.1.4, 19.1.5 19.2.0", []string{"19.1.5", "19.2.0"}, []string{"19.1.6"}},
		{"joined with and", "<14.2.24, >15.0.0 and <15.1.6", []string{"14.2.0", "15.1.5"}, []string{"14.2.24", "15.0.0", "15.1.6"}},
		{"no spaces", ">=1.0 <1.2", []string{"1.1"}, []string{"0.9", "1.2"}},
		{"inclusive end", "<= 3.4", []string{"3.4"}, []string{"3.4.1"}},
		{"exclusive start", "> 1.0, <= 1.2", []string{"1.1", "1.2"}, []string{"1.0", "1.3"}},
		{"hyphen span", "16.0.0 - 16.4.0", []string{"16.0.0", "16.4.0"}, []string{"16.4.1"}},
		{"spans without spaces", "1.0.0-1.2.0, v2.0-v2.3.1", []string{"1.0.0", "1.1.0", "1.2.0", "2.3.1"}, []string{"0.9", "1.2.1", "2.3.2"}},
		{"span without spaces up to a pre-release", "1.0.0-beta.1-1.2.0-rc.1", []string{"1.0.0-beta.2", "1.1.0"}, []string{"1.2.0"}},
		{"span between release lines", "1.2.x - 1.4.x, 2.0.x-2.1.x", []string{"1.2.0", "1.3.5", "1.4.9", "2.1.9"}, []string{"1.1.9", "1.5.0", "2.2.0"}},
		{"version list", "19.0.0, 19.0.1, 19.1.0", []string{"19.0.1", "19.1.0"}, []string{"19.0.2"}},
		{"single versions with a dash", "1.0.0-rc.1, 2.4.1-1.1, 3.0.0-20261201.1", []string{"1.0.0-rc.1", "2.4.1-1.1", "3.0.0-20261201.1"}, []string{"1.0.0", "2.4.1", "3.0.0", "4.0.0"}},
		{"a commit of a Go module", "< 0.1.2-0.20261201120000-abcdefabcdef", []string{"0.1.1", "0.1.2-0.20261101120000-abcdefabcdef"}, []string{"0.1.2"}},
		{"release line", "16.x, 1.9.x", []string{"16.0.0", "16.9.2", "1.9.4"}, []string{"15.9.9", "17.0.0-rc.1", "17.0.0", "1.10.0"}},
		{"a flaw that came back", "< 2.3.1 || >= 2.3.5", []string{"2.3.0", "2.3.5", "2.3.6", "2.4.0"}, []string{"2.3.1", "2.3.4"}},
		{"a fix on the line of an open range", ">= 2.0, < 2.3.6; >= 1.0", []string{"1.0", "2.3.5", "2.4.0"}, []string{"2.3.6", "2.3.7"}},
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
	for _, text := range []string{
		"", ";", "1.2 and earlier", "versions before the fix", "3.0.0+", "1.0.0-", "16-18", "1.0.0--1.2.0", "1.0.0..1.2.0",
		">= 16.x", "1.x.0", "1.x.0 - 2.0", "2.0 - 1.0", ">= 2.0, < 1.9", "> 2.0, <= 2.0",
	} {
		if ranges, err := ParseRanges(text); err == nil {
			t.Errorf("ParseRanges(%q) = %v, want an error", text, ranges)
		}
	}
}

func TestParseRangesKeepsWhatItCanRead(t *testing.T) {
	t.Parallel()
	for _, text := range []string{"< 1.2 || later", "2.x and later; < 1.2", "< 1.2 || 1.x.0 - 2.0", "1.x.0 - 2.0, < 1.2"} {
		ranges, err := ParseRanges(text)
		_, inside := ranges.Affected("1.1")
		_, outside := ranges.Affected("2.0")
		if err == nil || !inside || outside {
			t.Errorf("ParseRanges(%q) = %+v, %v", text, ranges, err)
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

func TestLineSaysWhatRangesMeanForATag(t *testing.T) {
	t.Parallel()
	ranges := Ranges{
		{Introduced: "19", LastAffected: EndOf("19")},
		{Introduced: "20.4.0", Fixed: "20.18.2"},
		{Introduced: "22.0.0", Fixed: "22.13.1"},
		{Introduced: "26.0", AfterIntroduced: true},
	}
	tests := []struct {
		line     string
		fixes    []string
		affected bool
	}{
		{"18", nil, false},
		{"19", nil, true},
		{"19.5", nil, true},
		{"20", []string{"20.18.2"}, true},
		{"20.3", nil, false},
		{"20.4", nil, true},
		{"20.18", []string{"20.18.2"}, true},
		{"20.19", nil, false},
		{"25", nil, false},
		{"26", nil, true},
		{"27", nil, true},
		{"", []string{"20.18.2", "22.13.1"}, true},
	}
	for _, tt := range tests {
		if fixes, affected := ranges.Line(tt.line); !slices.Equal(fixes, tt.fixes) || affected != tt.affected {
			t.Errorf("Line(%q) = %v, %v, want %v, %v", tt.line, fixes, affected, tt.fixes, tt.affected)
		}
	}
}

func TestNearestFixStaysOnTheReleaseLine(t *testing.T) {
	t.Parallel()
	fixes := []string{"19.3.1", "19.0.9", "19.1.10", "19.2.9"}
	for value, want := range map[string]string{
		"19.0.3": "19.0.9", "19.1.2": "19.1.10", "19.3.0": "19.3.1", "18.2.0": "19.0.9", "19.3.1": "", "20.0.0": "",
	} {
		if got := NearestFix(model.Component{Version: value}, fixes); got != want {
			t.Errorf("NearestFix(%s) = %q, want %q", value, got, want)
		}
	}
	if got := NearestFix(model.Component{Version: "1.0-rc1"}, []string{"1.0.2-canary.3", "1"}); got != "1" {
		t.Errorf("a fix with fewer parts is nearer: %q", got)
	}
}

func TestParseList(t *testing.T) {
	t.Parallel()
	for text, want := range map[string][]string{
		"v19.0.9, 19.1.10 || >=19.2.9 and later": {"19.0.9", "19.1.10", "19.2.9"},
		"16.1.0-canary.17":                       {"16.1.0-canary.17"},
		">=5.3.6, <5.4.0":                        {"5.3.6"},
		"6.28.0; 7.29.0":                         {"6.28.0", "7.29.0"},
		"3.3.2+":                                 {"3.3.2"},
		"":                                       nil,
	} {
		if got, ok := ParseList(text); !ok || !slices.Equal(got, want) {
			t.Errorf("ParseList(%q) = %v, %v, want %v", text, got, ok, want)
		}
	}
	for _, text := range []string{"16.3.?", "next release", "None"} {
		if got, ok := ParseList(text); ok {
			t.Errorf("ParseList(%q) = %v, want it rejected", text, got)
		}
	}
}

// The fixes are the ones Next.js published for GHSA-9qr9-h5gf-34mp and axios
// for its open ranges.
func TestPatchedClosesOpenRanges(t *testing.T) {
	t.Parallel()
	next := []string{"16.0.9", "15.5.8", "15.4.9", "15.6.0-canary.59"}
	tests := []struct {
		value string
		fixes []string
		want  bool
	}{
		{"16.0.8", next, false},
		{"16.0.9", next, true},
		{"16.2.0", next, true},
		{"15.4.8", next, false},
		{"15.4.10", next, true},
		{"15.3.0", next, false},
		{"15.7.0", next, true},
		{"14.2.0", next, false},
		{"17.0.0", next, true},
		{"1.21.2", []string{"1.16.0"}, true},
		{"1.15.9", []string{"1.16.0"}, false},
		{"1.21.2", []string{"0.9.5"}, false},
		{"1.0.0", nil, false},
	}
	for _, tt := range tests {
		if got := (Range{Introduced: "1.0"}).Patched(tt.value, tt.fixes); got != tt.want {
			t.Errorf("Patched(%s, %v) = %v, want %v", tt.value, tt.fixes, got, tt.want)
		}
	}
}

// Whatever a text names as affected must count as affected.
func FuzzParseRanges(f *testing.F) {
	for _, text := range []string{">= 1.0, < 1.2 || 2.x", "1.0.0-1.2.0; 1.2.x - 1.4.x", "< 6.28.0; 7.0.0 < 7.29.0", "<=2.0.5,>2", "1.0 1.1"} {
		f.Add(text)
	}
	f.Fuzz(func(t *testing.T, text string) {
		ranges, err := ParseRanges(text)
		if err == nil && len(ranges) == 0 {
			t.Errorf("ParseRanges(%q) found nothing and says nothing", text)
		}
		for _, r := range ranges {
			for _, bound := range []string{r.Introduced, r.LastAffected} {
				if bound == "" || bound == r.Introduced && r.AfterIntroduced {
					continue
				}
				if _, ok := ranges.Affected(bound); !ok {
					t.Errorf("%s should be affected by %q", bound, text)
				}
			}
		}
	})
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
