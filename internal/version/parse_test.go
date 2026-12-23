package version

import (
	"slices"
	"testing"
)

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
