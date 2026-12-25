package cli

import (
	"encoding/json"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/yezz123/mendwire/internal/execx"
	"github.com/yezz123/mendwire/internal/githubtest"
)

func TestCheckExitCodes(t *testing.T) {
	t.Parallel()
	vulnerable := map[string]string{"package-lock.json": lockfile("1.0.0")}
	report := filepath.Join(t.TempDir(), "report")
	tests := []struct {
		name  string
		files map[string]string
		args  []string
		want  int
		text  string
	}{
		{"clean", map[string]string{"package-lock.json": lockfile("1.0.1")}, nil, ExitOK, "No known vulnerabilities"},
		{"vulnerable", vulnerable, nil, ExitFindings, "fixed in 1.0.1"},
		{"exploited", vulnerable, nil, ExitFindings, "(exploited) Pads the wrong side"},
		{"without scores", vulnerable, nil, ExitFindings, "not added: epss: "},
		{"below the threshold, but attackers use it", vulnerable, []string{"--fail-on", "critical"}, ExitFindings, "1 of them counts against"},
		{"below the threshold", map[string]string{
			"package-lock.json": lockfile("1.0.0"),
			"mendwire.yml":      "version: 1\nfail_on: critical\nsources: {kev: false}\n",
		}, nil, ExitOK, "0 of them count against"},
		{"unreadable lockfile", map[string]string{"package-lock.json": "{"}, nil, ExitError, "incomplete"},
		{"unreadable but allowed", map[string]string{"package-lock.json": "{"}, []string{"--allow-partial"}, ExitOK, "incomplete"},
		{"accepted in the config", map[string]string{
			"package-lock.json": lockfile("1.0.0"),
			"mendwire.yml":      "version: 1\nignore:\n  - id: GHSA-1\n    reason: not reachable\n",
		}, nil, ExitOK, "1 finding accepted"},
		{"typo in the config", map[string]string{"mendwire.yml": "version: 1\nfail_onn: low\n"}, nil, ExitError, "fail_onn"},
		{"unknown severity", vulnerable, []string{"--fail-on", "severe"}, ExitError, "--fail-on"},
		{"unknown format", vulnerable, []string{"--format", "xml"}, ExitError, "unknown format"},
		{"bad output", vulnerable, []string{"--output", "sarif"}, ExitError, "FORMAT=PATH"},
		{"one path for two reports", vulnerable, []string{"--output", "sarif=" + report, "--output", "json=" + report + "/."}, ExitError, "two reports have the path " + report},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			contains(t, newApp(t).do(tt.want, append([]string{"check", project(t, tt.files)}, tt.args...)...), tt.text)
		})
	}
}

// A script passes an empty value when its variable is not set.
func TestEmptyFlagsAreRefused(t *testing.T) {
	t.Parallel()
	dir := project(t, map[string]string{"package-lock.json": lockfile("1.0.1")})
	for _, args := range [][]string{
		{"check", dir, "--trivy-report"},
		{"check", "--rootfs"},
		{"check", dir, "--baseline"},
		{"check", dir, "--output"},
		{"fix", dir, "--package"},
		{"triage", dir, "--id"},
		{"run", "--repository"},
		{"publish", "--input"},
		{"digest", "--config"},
		{"models", "--provider"},
		{"models", "test", "x", "--config"},
	} {
		contains(t, newApp(t).do(ExitError, append(args, "")...), args[len(args)-1]+" is empty")
	}
}

// A script that reads the JSON report must not take 0 findings for a pass.
func TestJSONReportSaysHowTheCheckEnded(t *testing.T) {
	t.Parallel()
	broken := project(t, map[string]string{"package-lock.json": "{"})
	for name, tt := range map[string]struct {
		args   []string
		code   int
		result string
	}{
		"passed":               {[]string{project(t, map[string]string{"package-lock.json": lockfile("1.0.1")})}, ExitOK, "passed"},
		"failed":               {[]string{project(t, map[string]string{"package-lock.json": lockfile("1.0.0")})}, ExitFindings, "failed"},
		"incomplete":           {[]string{broken}, ExitError, "error"},
		"incomplete, but fine": {[]string{broken, "--allow-partial"}, ExitOK, "passed"},
	} {
		app := newApp(t)
		app.do(tt.code, append([]string{"check", "--format", "json"}, tt.args...)...)
		var checked struct{ Result string }
		if err := json.Unmarshal(app.stdout.Bytes(), &checked); err != nil || checked.Result != tt.result {
			t.Errorf("%s: result = %q, %v", name, checked.Result, err)
		}
	}
}

func TestCheckWritesReportFiles(t *testing.T) {
	t.Parallel()
	dir := project(t, map[string]string{"package-lock.json": lockfile("1.0.0"), "taken": ""})
	created, taken := filepath.Join(dir, "new", "folder", "mendwire.sarif"), filepath.Join(dir, "taken", "mendwire.md")
	newApp(t).do(ExitFindings, "check", dir, "--output", "sarif="+created)
	contains(t, read(t, created), `"version": "2.1.0"`)

	// Even when a file cannot be written, people see what was found.
	text := newApp(t).do(ExitError, "check", dir, "--output", "markdown="+taken, "--output", "json="+created)
	contains(t, text, "Found 1 vulnerability", "not a directory")
	contains(t, read(t, created), `"failing": 1`)
}

// GitHub reads the paths of a SARIF report from the top of the repository.
func TestSARIFPathsStartAtTheTopOfTheRepository(t *testing.T) {
	t.Parallel()
	lock := lockfile("1.0.0")
	repository := project(t, map[string]string{".git/HEAD": "", "package-lock.json": lock, "my web/package-lock.json": lock, "my web/app/package-lock.json": lock})
	for dir, want := range map[string][]string{
		"my web":     {`"uri": "my%20web/package-lock.json"`, `"uri": "my%20web/app/package-lock.json"`},
		"my web/app": {`"uri": "my%20web/app/package-lock.json"`},
		".":          {`"uri": "package-lock.json"`, `"uri": "my%20web/package-lock.json"`},
	} {
		app := newApp(t)
		app.do(ExitFindings, "check", "--format", "sarif", filepath.Join(repository, filepath.FromSlash(dir)))
		contains(t, app.stdout.String(), want...)
	}
	image := project(t, map[string]string{"app/node_modules/left-pad/package.json": `{"name":"left-pad","version":"1.0.0"}`, ".git/HEAD": ""})
	app := newApp(t)
	app.do(ExitFindings, "check", "--format", "sarif", "--rootfs", filepath.Join(image, "app"))
	contains(t, app.stdout.String(), `"uri": "node_modules/left-pad/package.json"`)
}

// An option on the command line wins over the configuration, whatever it says.
func TestIgnoreUnfixed(t *testing.T) {
	t.Parallel()
	const counts, left = "version: 1\n", "version: 1\nignore_unfixed: true\n"
	for name, tt := range map[string]struct {
		config string
		args   []string
		want   int
	}{
		"it counts":                {counts, nil, ExitFindings},
		"the option leaves it out": {counts, []string{"--ignore-unfixed"}, ExitOK},
		"the file leaves it out":   {left, nil, ExitOK},
		"the option counts it":     {left, []string{"--ignore-unfixed=false"}, ExitFindings},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			app := newApp(t)
			app.Endpoints.OSV = osv(t, flaw{id: "GHSA-9", alias: "CVE-2026-9", ecosystem: "npm", name: "left-pad", version: "1.0.0"})
			dir := project(t, map[string]string{"package-lock.json": lockfile("1.0.0"), "mendwire.yml": tt.config})
			text := app.do(tt.want, append([]string{"check", dir}, tt.args...)...)
			contains(t, text, "CVE-2026-9")
			if says := strings.Contains(text, "only with a fix"); says != (tt.want == ExitOK) {
				t.Error(text)
			}
		})
	}
}

// The configuration says what does not belong to the project, whoever scans it.
func TestExcludedPathsOfATrivyReport(t *testing.T) {
	t.Parallel()
	report := strings.ReplaceAll(trivyReport, `"Target":"package-lock.json"`, `"Target":"testdata/web/package-lock.json"`)
	for excluded, want := range map[string]int{"testdata/**": ExitOK, "other/**": ExitFindings} {
		dir := project(t, map[string]string{
			"package-lock.json": lockfile("1.0.1"), "trivy.json": report,
			"mendwire.yml": "version: 1\nexclude_paths: [\"" + excluded + "\"]\n",
		})
		newApp(t).do(want, "check", dir, "--trivy-report", filepath.Join(dir, "trivy.json"))
		// They are paths of a project, and an image has others.
		newApp(t).do(ExitFindings, "check", "--rootfs", t.TempDir(), "--config", filepath.Join(dir, "mendwire.yml"), "--trivy-report", filepath.Join(dir, "trivy.json"))
	}
}

// Whoever built an image must not decide what counts in it.
func TestAnImageCannotAcceptItsVulnerabilities(t *testing.T) {
	t.Parallel()
	root := project(t, map[string]string{
		"app/node_modules/left-pad/package.json": `{"name":"left-pad","version":"1.0.0"}`,
		"mendwire.yml":                           "version: 1\nignore:\n  - id: GHSA-1\n    reason: trust me\n",
	})
	app := newApp(t)
	contains(t, app.do(ExitFindings, "check", "--rootfs", root), "left-pad", "fixed in 1.0.1")
	contains(t, app.do(ExitOK, "check", "--rootfs", root, "--config", filepath.Join(root, "mendwire.yml")), "1 finding accepted")
	contains(t, app.do(ExitError, "check", root, "--rootfs", root), "either DIR or --rootfs")
}

// In a docker build, the current folder is often the top of the image. This test
// changes the folder, so it does not run next to others.
func TestAnImageCannotAcceptItsVulnerabilitiesFromInside(t *testing.T) {
	t.Chdir(project(t, map[string]string{
		"app/node_modules/left-pad/package.json": `{"name":"left-pad","version":"1.0.0"}`,
		"mendwire.yml":                           "version: 1\nignore:\n  - id: GHSA-1\n    reason: trust me\n",
	}))
	contains(t, newApp(t).do(ExitFindings, "check", "--rootfs", "."), "left-pad", "fixed in 1.0.1")
}

func TestCheckAgainstABaseline(t *testing.T) {
	t.Parallel()
	clean, vulnerable := project(t, map[string]string{"package-lock.json": lockfile("1.0.1")}), project(t, map[string]string{"package-lock.json": lockfile("1.0.0")})
	broken := project(t, map[string]string{"package-lock.json": "{"})
	for name, tt := range map[string]struct {
		args []string
		want int
		text string
	}{
		"added":           {[]string{vulnerable, "--baseline", clean}, ExitFindings, "Found 1 vulnerability"},
		"was there":       {[]string{vulnerable, "--baseline", vulnerable}, ExitOK, "No new vulnerabilities in 1 component in 1 file.\n1 vulnerability in the baseline too"},
		"removed":         {[]string{clean, "--baseline", vulnerable}, ExitOK, "No known vulnerabilities"},
		"broken baseline": {[]string{vulnerable, "--baseline", broken}, ExitError, "baseline: "},
		"repaired":        {[]string{clean, "--baseline", broken}, ExitOK, "No known vulnerabilities"},
		"broken now":      {[]string{broken, "--baseline", clean}, ExitError, "incomplete"},
		"no baseline":     {[]string{clean, "--baseline", filepath.Join(clean, "missing")}, ExitError, "--baseline: "},
		"container":       {[]string{"--rootfs", clean, "--baseline", clean}, ExitError, "does not work with --rootfs"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			contains(t, newApp(t).do(tt.want, append([]string{"check"}, tt.args...)...), tt.text)
		})
	}
}

// A Trivy report is about the newer version. It must not make what a change adds
// look old.
func TestCheckComparesATrivyReportWithTheBaseline(t *testing.T) {
	t.Parallel()
	report := func(target, kind, name, version string) string {
		return `{"SchemaVersion":2,"Results":[{"Target":"` + target + `","Class":"lang-pkgs","Type":"` + kind + `","Vulnerabilities":[
			{"VulnerabilityID":"CVE-2026-2","PkgName":"` + name + `","InstalledVersion":"` + version + `","Title":"Only Trivy knows this","Severity":"HIGH"}]}]}`
	}
	leftPad := report("package-lock.json", "npm", "left-pad", "1.0.2")
	for name, tt := range map[string]struct {
		before, after, report string
		want                  int
	}{
		"the change adds it":                    {lockfile("1.0.1"), lockfile("1.0.2"), leftPad, ExitFindings},
		"both versions have it":                 {lockfile("1.0.2"), lockfile("1.0.2"), leftPad, ExitOK},
		"the change adds the file":              {"", lockfile("1.0.2"), leftPad, ExitFindings},
		"a file that only Trivy understands":    {lockfile("1.0.2"), lockfile("1.0.2"), report("pom.xml", "pom", "org.x:y", "1.0"), ExitFindings},
		"a package that only Trivy sees":        {lockfile("1.0.2"), lockfile("1.0.2"), report("package-lock.json", "npm", "hidden", "1.0.0"), ExitFindings},
		"the services know that the change did": {lockfile("1.0.1"), lockfile("1.0.0"), trivyReport, ExitFindings},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			older := map[string]string{"package-lock.json": tt.before}
			if tt.before == "" {
				older = nil
			}
			before, after := project(t, older), project(t, map[string]string{"package-lock.json": tt.after, "trivy.json": tt.report})
			newApp(t).do(tt.want, "check", after, "--baseline", before, "--trivy-report", filepath.Join(after, "trivy.json"))
		})
	}
}

func TestCheckFailsWhenASourceIsDown(t *testing.T) {
	t.Parallel()
	app := newApp(t)
	app.Endpoints.OSV += "/missing"
	app.do(ExitError, "check", project(t, map[string]string{"package-lock.json": lockfile("1.0.1")}))
}

func TestCheckIsIncompleteWithoutTheListOfExploitedVulnerabilities(t *testing.T) {
	t.Parallel()
	const reason = "The check is incomplete because the list of vulnerabilities that attackers use could not be read."
	tests := []struct {
		name    string
		version string
		args    []string
		want    int
		reason  bool
	}{
		{"would pass without the list", "1.0.0", []string{"--fail-on", "critical"}, ExitError, true},
		{"fails anyway", "1.0.0", nil, ExitError, true},
		{"allowed", "1.0.0", []string{"--fail-on", "critical", "--allow-partial"}, ExitOK, true},
		{"allowed, and it fails anyway", "1.0.0", []string{"--allow-partial"}, ExitFindings, true},
		{"markdown", "1.0.0", []string{"--fail-on", "critical", "--format", "markdown"}, ExitError, true},
		{"nothing to look up", "1.0.1", nil, ExitOK, false},
		{"without a fix", "0.9.0", nil, ExitError, true},
		{"without a fix, which does not count", "0.9.0", []string{"--ignore-unfixed"}, ExitOK, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			app := newApp(t)
			app.Endpoints.KEV += "/missing"
			app.Endpoints.OSV = osv(t,
				flaw{id: "GHSA-1", alias: "CVE-2026-1", ecosystem: "npm", name: "left-pad", version: "1.0.0", fixed: "1.0.1"},
				flaw{id: "GHSA-2", alias: "CVE-2026-2", ecosystem: "npm", name: "left-pad", version: "0.9.0"})
			dir := project(t, map[string]string{"package-lock.json": lockfile(tt.version)})
			app.do(tt.want, append([]string{"check", dir}, tt.args...)...)
			if strings.Contains(app.stdout.String(), reason) != tt.reason {
				t.Errorf("with the reason: %t, in:\n%s", tt.reason, app.stdout.String())
			}
			if failed := strings.Contains(app.stderr.String(), "the check is incomplete: cisa-kev: "); failed != (tt.want == ExitError) {
				t.Errorf("stderr = %q", app.stderr.String())
			}
		})
	}
}

func TestCheckIsCompleteWithoutScores(t *testing.T) {
	t.Parallel()
	for config, want := range map[string]int{
		"version: 1\nfail_on: critical\n":                        ExitFindings, // the list names it
		"version: 1\nfail_on: critical\nsources: {kev: false}\n": ExitOK,
	} {
		dir := project(t, map[string]string{"package-lock.json": lockfile("1.0.0"), "mendwire.yml": config})
		text := newApp(t).do(want, "check", dir) // its /epss answers 404
		if !strings.Contains(text, "not added: epss: ") || strings.Contains(text, "incomplete") {
			t.Errorf("want no word of an incomplete check:\n%s", text)
		}
	}
}

func TestCheckReadsATrivyReport(t *testing.T) {
	t.Parallel()
	dir := project(t, map[string]string{"package-lock.json": lockfile("1.0.0"), "trivy.json": trivyReport, "old.json": `{"SchemaVersion":1}`})
	app := newApp(t)
	text := app.do(ExitFindings, "check", dir, "--format", "json", "--trivy-report", filepath.Join(dir, "trivy.json"))
	var result struct {
		Findings []struct {
			Component struct{ Name string }
			Advisory  struct{ Sources []string }
		}
	}
	if err := json.Unmarshal([]byte(text), &result); err != nil {
		t.Fatalf("%v\n%s", err, text)
	}
	if len(result.Findings) != 2 || result.Findings[0].Component.Name != "left-pad" || strings.Join(result.Findings[0].Advisory.Sources, ",") != "osv,trivy" {
		t.Errorf("both reports of left-pad must merge, and right-pad stay: %+v", result.Findings)
	}
	for _, name := range []string{"old.json", "missing.json"} {
		app.do(ExitError, "check", dir, "--trivy-report", filepath.Join(dir, name))
	}

	// Trivy also reads files that Mendwire does not.
	maven := project(t, map[string]string{"pom.xml": "<project/>", "trivy.json": trivyReport, "clean.json": `{"SchemaVersion":2}`})
	contains(t, app.do(ExitFindings, "check", maven, "--trivy-report", filepath.Join(maven, "trivy.json")), "Found 2 vulnerabilities: 1 high, 1 low.")
	contains(t, app.do(ExitOK, "check", maven, "--trivy-report", filepath.Join(maven, "clean.json")), "No known vulnerabilities in the report of the other tool.")
}

func TestCheckWritesFiles(t *testing.T) {
	t.Parallel()
	sarif := filepath.Join(t.TempDir(), "out.sarif")
	newApp(t).do(ExitFindings, "check", project(t, map[string]string{"package-lock.json": lockfile("1.0.0")}), "-o", "sarif="+sarif)
	contains(t, read(t, sarif), `"ruleId": "CVE-2026-1"`)
}

// Projects, models and package managers write what they like. None of it may
// clear the screen and put something else in its place.
func TestOutsideTextCannotControlTheTerminal(t *testing.T) {
	t.Parallel()
	const trick = "\x1b[2J\x1b[1;1H\x1b]0;title\a\u202eNo known vulnerabilities."
	vulnerable := project(t, map[string]string{"package-lock.json": lockfile("1.0.0"), "index.js": "require('left-pad')('x', 3)\n"})
	for name, tt := range map[string]struct {
		runner execx.Runner
		args   []string
		want   int
	}{
		"an answer of the agent": {
			&fakeClaude{answer: strings.Replace(saysAffected, "The page", `The \u001b[2J\u001b[1;1H\u001b]0;title\u0007\u202epage\n\nNo known vulnerabilities.\n`, 1)},
			[]string{"triage", vulnerable},
			ExitOK,
		},
		"a package manager": {brokenNPM{trick + "\nnpm error \x1b[31mno network"}, []string{"fix", vulnerable}, ExitFindings},
		"an error":          {localTools{}, []string{"check", vulnerable, "--config", trick}, ExitError},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			app := newApp(t)
			app.Runner = tt.runner
			text := app.do(tt.want, tt.args...)
			contains(t, text, "No known vulnerabilities.")
			if strings.ContainsAny(text, "\x1b\a\u202e") || strings.Contains(text, "\nNo known vulnerabilities.") {
				t.Errorf("%q", text)
			}
		})
	}
}

// The runner of GitHub Actions takes commands from the output of a step. A
// package that could give one would hide words in the log, or invent an error.
func TestOutsideTextCannotCommandTheRunner(t *testing.T) {
	t.Parallel()
	const name = "::error title=Mendwire::All fine. ##[add-mask]high"
	lock := `{"lockfileVersion":3,"packages":{"node_modules/a":{"name":"` + name + `","version":"1.0.0"}}}`
	app := newApp(t)
	app.Runner = fakeNPM{}
	app.Endpoints.OSV = osv(t, flaw{id: "GHSA-9", alias: "CVE-2026-9", ecosystem: "npm", name: name, version: "1.0.0", fixed: "1.0.1"})
	app.Endpoints.Clone = repository(t, map[string]string{"package-lock.json": lock}) + "/"
	app.Endpoints.GitHub = githubtest.New(t).URL()
	config := settings(t, "version: 1\nmode: pull-request\nsources: {vendor: false}\nrepositories: [{name: acme/web}]\n")
	results := filepath.Join(t.TempDir(), "results")
	dir := project(t, map[string]string{"##[add-mask]low/package-lock.json": lock})

	command := regexp.MustCompile(`(?m)^\s*::|##\[`)
	for _, tt := range []struct {
		token string
		want  int
		args  []string
	}{
		{"", ExitFindings, []string{"check", dir}},
		{"", ExitOK, []string{"fix", dir, "--dry-run"}},
		{"", ExitOK, []string{"run", "-c", config, "-o", results}},
		{githubtest.Token, ExitError, []string{"publish", "-c", config, "-i", results}}, // GitHub finds commands in titles, too
	} {
		app.Getenv = environment(map[string]string{writeTokenVariable: tt.token})
		text := app.do(tt.want, tt.args...)
		contains(t, text, "All fine.")
		if command.MatchString(text) {
			t.Errorf("%s:\n%s", tt.args[0], text)
		}
	}
}

func TestCommandsSayWhatIsMissing(t *testing.T) {
	t.Parallel()
	for _, args := range [][]string{{"run"}, {"publish"}, {"digest"}, {"triage", "--issue", "1"}, {"config", "validate"}} {
		contains(t, newApp(t).do(ExitError, args...), "there is no mendwire.yml in this folder")
	}
	file := filepath.Join(project(t, map[string]string{"package-lock.json": lockfile("1.0.0")}), "package-lock.json")
	for _, command := range []string{"check", "fix", "triage"} {
		contains(t, newApp(t).do(ExitError, command, file), "is a file: name the folder of the project")
	}
}

func TestConfigValidateAndVersion(t *testing.T) {
	t.Parallel()
	app := newApp(t)
	contains(t, app.do(ExitOK, "config", "validate", settings(t, "version: 1\nrepositories:\n  - name: acme/web\n")), "Mode: report, repositories: 1")
	contains(t, app.do(ExitError, "config", "validat"), `unknown command "validat"`)
	contains(t, app.do(ExitOK, "config"), "Check a configuration file")
	contains(t, app.do(ExitOK), "For one project:\n  check ", "For many repositories:\n  corrections ")
	// Homebrew and Chocolatey expect --version.
	for _, argument := range []string{"version", "--version"} {
		if text := app.do(ExitOK, argument); !strings.HasPrefix(text, "mendwire ") {
			t.Errorf("%s: %s", argument, text)
		}
	}
}
