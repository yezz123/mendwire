package version

import (
	"slices"
	"testing"

	"github.com/yezz123/mendwire/internal/model"
)

func TestEndOfClosesALine(t *testing.T) {
	t.Parallel()
	for _, line := range []string{"1.9", "1.9.*", "1.9*", "1.9.x"} {
		end := EndOf(line)
		if !SameLine(end, "1.9", 2) || Compare(end, "1.9.20261223235959") <= 0 || Compare(end, "1.10.0-rc.1") >= 0 {
			t.Errorf("EndOf(%q) = %q", line, end)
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
