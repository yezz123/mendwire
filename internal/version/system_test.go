package version

import (
	"cmp"
	"testing"

	"github.com/yezz123/mendwire/internal/model"
)

func TestOrderOfLinuxPackages(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, distribution string
		increasing         []string // so each pair checks both directions
	}{
		{"security updates", "Debian:12", []string{"2.36-9", "2.36-9+deb12u1", "2.36-9+deb12u3", "2.36-9+deb12u10", "2.36-10"}},
		{"backports", "Debian:12", []string{"3.0.11-1~deb12u1", "3.0.11-1~deb12u2", "3.0.11-1", "3.0.12-1", "1:1.0-1"}},
		{"repacked source", "Debian:12", []string{"2.5.0-1", "2.5.0+dfsg-1", "2.5.0+dfsg-1.1", "2.5.0+dfsg-2", "2.5.1-1"}},
		{"revisions", "Debian:12", []string{"1.2", "1.2-1", "1.2-5", "1.2.3-1"}},
		{"Debian's policy", "Debian:12", []string{"~~", "~~a", "~", "", "a"}},
		{"Ubuntu", "Ubuntu:24.04:LTS", []string{"7.81.0-1", "7.81.0-1ubuntu1", "7.81.0-1ubuntu1.9", "7.81.0-1ubuntu1.16", "7.81.0-2"}},
		{"Alpine letters", "Alpine:v3.22", []string{"1.1.1-r0", "1.1.1a-r0", "1.1.1o-r0", "1.1.1p-r0", "1.1.1p-r1", "1.1.1p-r10", "1.1.1.1-r0"}},
		{"Alpine suffixes", "Alpine:v3.22", []string{"9.0_alpha1-r0", "9.0_rc1-r0", "9.0-r0", "9.0_git20260101-r0", "9.0_p1-r1", "9.0_p1-r2", "9.0a-r0", "9.0.1-r0"}},
		{"Red Hat", "redhat", []string{"4.18.0-305.el8", "4.18.0-305.3.1.el8_4", "4.18.0-305.10.2.el8_4", "4.18.0-348.el8", "4.18.0-348.2.1.el8_5", "1:1.0-1.el8"}},
		{"Fedora", "fedora", []string{"1.0~rc1-1.fc40", "1.0-1.fc40", "1.0-1.1.fc40", "1.0^git1-1.fc40", "1.0.1-1.fc40"}},
		{"signs of rpm", "amazon", []string{
			"1.0~rc1~git123", "1.0~rc1", "1.0~rc1^git1", "1.0~rc2", "1.0", "1.0^", "1.0^git1~pre", "1.0^git1", "1.0^git2", "1.0^20260101", "1.0a", "1.0.1", "1.010",
		}},
		{"words and numbers of rpm", "rocky", []string{"xyz.4", "xyz10", "xyz10.1", "2.0.1", "2.0.1a", "5.5p1", "5.5p2", "5.5p10", "5.6p1", "8", "10a2", "10b2", "10xyz", "10.1xyz"}},
	}
	for _, tt := range tests {
		compare := Order(model.Component{Kind: model.KindOS, Ecosystem: tt.distribution})
		for i, a := range tt.increasing {
			for j, b := range tt.increasing {
				if got, want := compare(a, b), cmp.Compare(i, j); got != want {
					t.Errorf("%s: compare(%q, %q) = %d, want %d", tt.name, a, b, got, want)
				}
			}
		}
	}
	// For dpkg and apk a letter comes before a sign, and rpm skips the signs.
	for _, distribution := range []string{"Debian:12", "echo", "Ubuntu:24.04:LTS", "Alpine:v3.22", "Chainguard", "minimos", "Wolfi", "redhat"} {
		order := Order(model.Component{Kind: model.KindOS, Ecosystem: distribution})("1.1.1k-1", "1.1.1+dfsg-1")
		if want := map[bool]int{true: 1, false: -1}[distribution == "redhat"]; order != want {
			t.Errorf("%s: order = %d, want %d", distribution, order, want)
		}
	}
	redhat := Order(model.Component{Kind: model.KindOS, Ecosystem: "redhat"})
	for _, same := range [][2]string{{"1.0-1.el8", "0:1.0-1.el8"}, {"2_0", "2.0"}, {"1.05", "1.5"}, {"1.0.", "1.0"}} {
		if order := redhat(same[0], same[1]); order != 0 {
			t.Errorf("rpm calls %s and %s the same, got %d", same[0], same[1], order)
		}
	}
}
