package source

import (
	"cmp"
	"fmt"
	"strings"
	"testing"

	"github.com/yezz123/mendwire/internal/httpx"
	"github.com/yezz123/mendwire/internal/model"
)

// threat returns a source that knows of one threat to a runtime. It has a CVE
// record for each list of affected products, and the title "by hand".
func threat(t *testing.T, runtime string, affected ...string) *ZeroWire {
	t.Helper()
	bodies := map[string]string{}
	var ids []string
	for i, list := range affected {
		id := fmt.Sprintf("CVE-%d", i+1)
		ids = append(ids, `"`+id+`"`)
		bodies["/"+id] = `{"cveMetadata":{"cveId":"` + id + `","state":"PUBLISHED"},"containers":{"cna":{"affected":[` + list + `]}}}`
	}
	bodies["/feed"] = `{"items":[{"title":"by hand","tags":["` + zeroWireRuntimes[runtime].tags[0] + `"],"_zero_wire":{"cves":[` + strings.Join(ids, ",") + `]}}]}`
	url := serve(t, bodies)
	return NewZeroWire(httpx.New("test"), url+"/feed", url+"/")
}

// verdict says in a few words what the source answers about one component.
func verdict(t *testing.T, source *ZeroWire, component model.Component) string {
	t.Helper()
	result, err := source.Find(t.Context(), []model.Component{component})
	if err != nil {
		t.Fatal(err)
	}
	var said []string
	for _, match := range result.Matches {
		said = append(said, "affected, "+cmp.Or(match.Fixed, "no fix"))
	}
	for _, notice := range result.Notices {
		said = append(said, notice.Title)
	}
	return cmp.Or(strings.Join(said, " and "), "safe")
}

// The version entries have the forms of public records.
func TestZeroWireReadsVersionsOfCVERecords(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, runtime string
		affected      []string          // one for each CVE of the threat
		versions      map[string]string // what is said about an installed version
		tags          map[string]string // and about an image tag that moves
	}{
		{
			"Node.js ends old lines with a star, as in CVE-2025-23083", "node",
			[]string{`{"vendor":"NodeJS","product":"Node","defaultStatus":"unaffected","versions":[
				{"version":"17.0","status":"affected","lessThan":"17.*"},
				{"version":"19.0","status":"affected","lessThanOrEqual":"19.*"},
				{"version":"20.0","status":"affected","lessThan":"20.18.2"},
				{"version":"21.0","status":"affected","lessThan":"21.*"},
				{"version":"22.0","status":"affected","lessThan":"22.13.1"}]}`},
			map[string]string{
				"16.20.2": "safe", "17.0.0": "affected, no fix", "17.9.1": "affected, no fix", "18.20.0": "safe", "19.5.0": "affected, no fix",
				"20.18.1": "affected, 20.18.2", "20.18.2": "safe", "21.7.3": "affected, no fix", "22.13.0": "affected, 22.13.1", "24.0.0": "safe",
			},
			map[string]string{
				"18": "safe", "19": "by hand", "19.5": "by hand", "20": "Rebuild to pick up Node.js 20.18.2", "20.17": "by hand", "22.14": "safe",
				"": "Rebuild to pick up Node.js 22.13.1",
			},
		},
		{
			"Node.js names only the last affected release, as in CVE-2025-59466", "node",
			[]string{`{"vendor":"nodejs","product":"node","defaultStatus":"unaffected","versions":[
				{"version":"19.0","status":"affected","lessThan":"19.*"},
				{"version":"20.19.6","status":"affected","lessThanOrEqual":"20.19.6"},
				{"version":"22.21.1","status":"affected","lessThanOrEqual":"22.21.1"}]}`},
			map[string]string{
				"18.20.0": "safe", "19.5.0": "affected, no fix", "20.18.0": "by hand", "20.19.5": "by hand", "20.19.6": "affected, no fix",
				"20.20.0": "safe", "22.21.0": "by hand", "24.0.0": "safe",
			},
			map[string]string{"18": "safe", "20": "by hand", "20.18": "by hand", "20.20": "safe"},
		},
		{
			"MongoDB names old lines without their releases, as in CVE-2025-14847", "mongodb",
			[]string{`{"product":"MongoDB Server","versions":[
				{"version":"7.0","status":"affected","lessThan":"7.0.28"},{"version":"4.2","status":"affected"}]}`},
			map[string]string{"4.2.24": "by hand", "4.4.1": "safe", "7.0.27": "affected, 7.0.28", "7.0.28": "safe"},
			map[string]string{"4.2": "by hand", "4.4": "safe"},
		},
		{
			"a flaw without a fix", "node",
			[]string{`{"product":"node","versions":[{"version":"26.0.0","status":"affected","lessThan":"*"}]}`},
			map[string]string{"24.9.0": "safe", "26.1.0": "affected, no fix", "27.0.0": "affected, no fix"},
			map[string]string{"24": "safe", "26": "by hand", "26.1": "by hand", "27": "by hand", "": "by hand"},
		},
		{
			"a record that names the last affected version", "node",
			[]string{`{"product":"node","versions":[{"version":"26.2.0","status":"affected","lessThanOrEqual":"26.15.0"}]}`},
			map[string]string{"26.1.9": "safe", "26.15.0": "affected, no fix", "26.15.1": "safe"},
			map[string]string{"25": "safe", "26": "by hand", "26.1": "safe", "26.2": "by hand", "26.15": "by hand", "26.16": "safe"},
		},
		{
			"two flaws, and only one has a fix", "node",
			[]string{
				`{"product":"node","versions":[{"version":"26.0.0","status":"affected","lessThan":"26.15.1"}]}`,
				`{"product":"node","versions":[{"version":"26.9.0","status":"affected","lessThan":"*"}]}`,
			},
			map[string]string{"26.1.0": "affected, 26.15.1", "26.9.0": "affected, 26.15.1 and affected, no fix"},
			map[string]string{"26": "Rebuild to pick up Node.js 26.15.1 and by hand", "26.8": "by hand", "26.16": "by hand"},
		},
		{
			"one fix for each release line, as in nginx's CVE-2026-1642", "nginx",
			[]string{`{"vendor":"F5","product":"NGINX Open Source","defaultStatus":"unknown","versions":[
				{"version":"1.3.0","status":"affected","lessThan":"1.29.5","changes":[{"at":"1.28.2","status":"unaffected"}]}]}`},
			map[string]string{
				"1.2.9": "safe", "1.27.4": "affected, 1.28.2", "1.28.1": "affected, 1.28.2", "1.28.2": "safe", "1.28.3": "safe",
				"1.29.0": "affected, 1.29.5", "1.29.5": "safe", "1.30.0": "safe",
			},
			map[string]string{
				"1.27": "by hand", "1.28": "Rebuild to pick up nginx 1.28.2", "1.29": "Rebuild to pick up nginx 1.29.5", "1.30": "safe",
				"1": "Rebuild to pick up nginx 1.29.5",
			},
		},
		{
			"fixes for release lines and no end, as in nginx's CVE-2025-23419", "nginx",
			[]string{`{"vendor":"F5","product":"NGINX Open Source","versions":[{"version":"1.11.4","status":"affected","lessThan":"*",
				"changes":[{"at":"1.27.4","status":"unaffected"},{"at":"1.26.3","status":"unaffected"}]}]}`},
			map[string]string{
				"1.25.0": "affected, 1.26.3", "1.26.2": "affected, 1.26.3", "1.26.3": "safe", "1.27.3": "affected, 1.27.4", "1.27.4": "safe", "1.28.0": "safe",
			},
			map[string]string{"1.25": "by hand", "1.26": "Rebuild to pick up nginx 1.26.3", "1.28": "safe", "": "Rebuild to pick up nginx 1.27.4"},
		},
		{
			"a fix behind the last affected version, as in WordPress's CVE-2025-58674", "wordpress",
			[]string{`{"product":"WordPress","versions":[
				{"version":"6.7","status":"affected","lessThanOrEqual":"6.7.3","changes":[{"at":"6.7.4","status":"unaffected"}]},
				{"version":"6.8","status":"affected","lessThanOrEqual":"6.8.2","changes":[{"at":"6.8.3","status":"unaffected"}]}]}`},
			map[string]string{"6.7.3": "affected, 6.7.4", "6.7.4": "safe", "6.8.2": "affected, 6.8.3", "6.8.3": "safe"},
			map[string]string{"6.7": "Rebuild to pick up WordPress 6.7.4", "6.8": "Rebuild to pick up WordPress 6.8.3", "6.9": "safe"},
		},
		{
			"a flaw that came back", "nginx",
			[]string{`{"product":"nginx","versions":[
				{"version":"1.0.0","status":"affected","lessThan":"*","changes":[{"at":"1.5.0","status":"unaffected"},{"at":"1.8.0","status":"affected"}]}]}`},
			map[string]string{"1.4.0": "affected, 1.5.0", "1.8.1": "by hand"},
			map[string]string{"1.8": "by hand"},
		},
		{
			"Go names its standard library as the vendor, as in CVE-2024-45336", "go",
			[]string{`{"vendor":"Go standard library","product":"net/http","packageName":"net/http","defaultStatus":"unaffected","versions":[
				{"version":"0","status":"affected","lessThan":"1.22.11"},
				{"version":"1.23.0-0","status":"affected","lessThan":"1.23.5"},
				{"version":"1.24.0-0","status":"affected","lessThan":"1.24.0-rc.2"}]}`},
			map[string]string{
				"1.22.10": "affected, 1.22.11", "1.22.11": "safe", "1.23.4": "affected, 1.23.5", "1.23.5": "safe",
				"1.24.0-rc.1": "affected, 1.24.0-rc.2", "1.24.0": "safe", "1.27.5": "safe",
			},
			map[string]string{"1.21": "by hand", "1.23": "Rebuild to pick up Go 1.23.5", "1.25": "safe"},
		},
		{
			"Go's tools are not part of a program, as in CVE-2025-4674", "go",
			[]string{`{"vendor":"Go toolchain","product":"cmd/go","versions":[
				{"version":"0","status":"affected","lessThan":"1.23.11"},{"version":"1.24.0-0","status":"affected","lessThan":"1.24.5"}]}`},
			map[string]string{"1.23.10": "by hand", "1.23.11": "safe", "1.24.4": "by hand", "1.24.5": "safe"},
			map[string]string{"1.23": "by hand", "1.25": "safe"},
		},
		{
			"a flaw in Go's library and in its tools", "go",
			[]string{`{"vendor":"Go toolchain","product":"cmd/go","versions":[{"version":"0","status":"affected","lessThan":"1.26.2"}]},
				{"vendor":"Go standard library","product":"net/url","versions":[{"version":"1.26.0-0","status":"affected","lessThan":"1.26.1"}]},
				{"vendor":"Go standard library","product":"net/http","versions":[{"version":"0","status":"affected","lessThan":"1.25.9"}]}`},
			map[string]string{"1.25.8": "affected, 1.25.9", "1.25.9": "by hand", "1.26.0": "affected, 1.26.1", "1.26.1": "by hand", "1.26.2": "safe"},
			nil,
		},
		{
			"HAProxy names its edition, as in CVE-2025-11230", "haproxy",
			[]string{`{"vendor":"HAProxy Technologies","product":"HAProxy Community Edition","defaultStatus":"unaffected","versions":[
				{"version":"3.1.0","status":"affected","lessThan":"3.1.9"},{"version":"3.2.0","status":"affected","lessThan":"3.2.6"}]}`},
			map[string]string{"3.1.8": "affected, 3.1.9", "3.2.6": "safe"},
			map[string]string{"3.2": "Rebuild to pick up HAProxy 3.2.6"},
		},
		{
			"GitHub names the repository of WordPress, as in CVE-2024-31210", "wordpress",
			[]string{`{"vendor":"WordPress","product":"wordpress-develop","versions":[
				{"version":">= 6.4.0, < 6.4.3","status":"affected"},{"version":">= 6.3.0, < 6.3.3","status":"affected"}]}`},
			map[string]string{"6.3.2": "affected, 6.3.3", "6.4.3": "safe"},
			map[string]string{"6.4": "Rebuild to pick up WordPress 6.4.3"},
		},
		{
			"another product of the same vendor", "redis",
			[]string{
				`{"vendor":"redis","product":"redis","versions":[{"version":"< 8.2.2","status":"affected"}]}`,
				`{"vendor":"redis","product":"hiredis","versions":[{"version":"< 9.0.0","status":"affected"}]}`,
			},
			map[string]string{"8.2.1": "affected, 8.2.2", "8.2.2": "safe"},
			nil,
		},
		{
			"PHP starts with a line, as in CVE-2026-109618", "php",
			[]string{`{"product":"PHP","versions":[
				{"version":"8.3.*","status":"affected","lessThan":"8.3.36"},{"version":"8.4.*","status":"affected","lessThan":"8.4.27"}]}`},
			map[string]string{"8.2.30": "safe", "8.3.0": "affected, 8.3.36", "8.4.26": "affected, 8.4.27", "8.4.27": "safe"},
			map[string]string{"8.2": "safe", "8.3": "Rebuild to pick up PHP 8.3.36"},
		},
		{
			"ranges in the version, as GitHub writes them", "redis",
			[]string{`{"product":"redis","versions":[
				{"version":">= 7.4.0, < 7.4.2","status":"affected"},{"version":"7.2.0 - 7.2.6","status":"affected"},{"version":"6.x","status":"affected"}]}`},
			map[string]string{"6.2.1": "affected, no fix", "7.0.0": "safe", "7.2.3": "affected, no fix", "7.2.7": "safe", "7.4.1": "affected, 7.4.2", "7.4.2": "safe"},
			map[string]string{"6": "by hand", "7.4": "Rebuild to pick up Redis 7.4.2", "8": "safe"},
		},
		{
			"one range of two is readable", "redis",
			[]string{`{"product":"redis","versions":[{"version":">= 7.4.0, < 7.4.2 || 7.2.x and older","status":"affected"}]}`},
			map[string]string{"7.2.7": "by hand", "7.4.1": "affected, 7.4.2", "7.4.2": "by hand"},
			nil,
		},
		{
			"a list that names safe versions too", "node",
			[]string{`{"product":"node","versions":[
				{"version":"24.0.0","status":"unaffected"},{"version":"26.0.0","status":"affected","lessThan":"26.15.1"}]}`},
			map[string]string{"24.0.0": "safe", "26.1.0": "affected, 26.15.1"},
			nil,
		},
		{
			"old lines that nobody checked", "apache",
			[]string{`{"vendor":"Apache Software Foundation","product":"Apache HTTP Server","defaultStatus":"unaffected","versions":[
				{"version":"2.4.0","status":"affected","lessThanOrEqual":"2.4.63"},{"version":"2.0","status":"unknown","lessThan":"2.4.0"}]}`},
			map[string]string{"1.3.42": "safe", "2.2.34": "by hand", "2.4.63": "affected, no fix", "2.4.64": "safe"},
			map[string]string{"2.2": "by hand"},
		},
		{
			"Grafana puts a fix behind the +, as in CVE-2025-6023", "grafana",
			[]string{`{"vendor":"Grafana","product":"Grafana","defaultStatus":"unaffected","versions":[
				{"version":"12.0.x","status":"affected","lessThan":"12.0.2+security-01","versionType":"semver"},
				{"version":"11.6.x","status":"affected","lessThan":"11.6.3+security-01","versionType":"semver"}]}`},
			map[string]string{"11.6.2": "affected, 11.6.3+security-01", "11.6.3": "by hand", "11.6.4": "safe", "12.0.1": "affected, 12.0.2+security-01", "12.0.2": "by hand", "12.0.3": "safe"},
			map[string]string{"12.0": "Rebuild to pick up Grafana 12.0.2+security-01"},
		},
		{
			"every version that is not in the list is affected", "node",
			[]string{`{"product":"node","defaultStatus":"affected","versions":[
				{"version":"26.0.0","status":"affected","lessThan":"26.15.1"},{"version":"24.18.0","status":"unaffected"}]}`},
			map[string]string{"26.1.0": "affected, 26.15.1", "24.17.0": "by hand"},
			map[string]string{"24": "by hand", "26": "Rebuild to pick up Node.js 26.15.1"},
		},
		{
			"no first version", "memcached",
			[]string{
				`{"product":"memcached","versions":[{"version":"unspecified","status":"affected","lessThan":"1.6.22"}]}`,
				`{"product":"memcached","versions":[{"version":"*","status":"affected","lessThanOrEqual":"1.5.22"}]}`,
			},
			map[string]string{"1.4.0": "affected, 1.6.22 and affected, no fix", "1.6.1": "affected, 1.6.22", "1.6.22": "safe"},
			map[string]string{"1.4": "by hand", "1.6": "Rebuild to pick up Memcached 1.6.22"},
		},
		{
			"a start that is no version", "memcached",
			[]string{`{"product":"memcached","versions":[
				{"version":"n/a","status":"affected","lessThanOrEqual":" 1.6.21 ","changes":[{"at":"1.6.22","status":"unaffected"}]}]}`},
			map[string]string{"1.5.0": "affected, 1.6.22", "1.6.22": "safe"},
			map[string]string{"1.6": "Rebuild to pick up Memcached 1.6.22"},
		},
		{
			"an unknown range ends without a fix", "memcached",
			[]string{`{"product":"memcached","defaultStatus":"affected","versions":[
				{"version":"1.6.0","status":"affected","lessThan":"1.6.22"},{"version":"1.7.0","status":"unknown","lessThan":"1.7.4"}]}`},
			map[string]string{"1.6.21": "affected, 1.6.22", "1.7.3": "by hand", "1.7.4": "by hand", "1.7.5": "by hand"},
			nil,
		},
		{
			"commits beside versions", "memcached",
			[]string{`{"product":"memcached","versions":[
				{"version":"0","status":"affected","lessThan":"1.6.22","versionType":"semver"},
				{"version":"0","status":"affected","lessThan":"76a6c363c18cfe7b6a1524ae64202ac9db330767","versionType":"git"}]}`},
			map[string]string{"1.6.21": "affected, 1.6.22", "1.6.22": "safe"},
			map[string]string{"1.6": "Rebuild to pick up Memcached 1.6.22"},
		},
		{
			"two flaws, and only one record is readable", "memcached",
			[]string{
				`{"product":"memcached","versions":[{"version":"1.6.0","status":"affected","lessThan":"1.6.22"}]}`,
				`{"product":"memcached","versions":[{"version":"n/a","status":"affected"}]}`,
			},
			map[string]string{"1.6.1": "affected, 1.6.22 and by hand", "1.6.22": "by hand"},
			nil,
		},
		{
			"only exact versions, as Oracle writes them", "java",
			[]string{`{"product":"Oracle Java SE","versions":[{"version":"21.0.13","status":"affected"}]}`},
			map[string]string{"21.0.13": "affected, no fix", "21.0.5": "by hand"},
			map[string]string{"21": "by hand", "25": "by hand", "": "by hand"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			source := threat(t, tt.runtime, tt.affected...)
			for value, want := range tt.versions {
				if got := verdict(t, source, runtime(tt.runtime, value, false)); got != want {
					t.Errorf("%s@%s: %s, want %s", tt.runtime, value, got, want)
				}
			}
			for tag, want := range tt.tags {
				if got := verdict(t, source, runtime(tt.runtime, tag, true)); got != want {
					t.Errorf("%s:%s: %s, want %s", tt.runtime, tag, got, want)
				}
			}
		})
	}
}

func TestUnreadableVersionsNeedALook(t *testing.T) {
	t.Parallel()
	for _, entry := range []string{
		`"version":"before 1.5.4"`,
		`"version":"1.5.0","lessThan":"unspecified"`,
		`"version":"1.5.0","lessThan":"1.4.9"`,
		`"version":"R5","lessThan":"R6"`,
		`"version":"0","lessThan":"*","changes":[{"at":"the next release","status":"unaffected"}]`,
	} {
		source := threat(t, "memcached", `{"product":"memcached","versions":[
			{"status":"affected","version":"1.6.0","lessThan":"1.6.22"},{"status":"affected",`+entry+`}]}`)
		for value, want := range map[string]string{"1.5.0": "by hand", "1.6.1": "affected, 1.6.22"} {
			if got := verdict(t, source, runtime("memcached", value, false)); got != want {
				t.Errorf("%s with %s: %s, want %s", value, entry, got, want)
			}
		}
		if got := verdict(t, source, runtime("memcached", "1.5", true)); got != "by hand" {
			t.Errorf("tag 1.5 with %s: %s", entry, got)
		}
	}
}
